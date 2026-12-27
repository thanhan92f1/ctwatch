package ctwatch

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Searcher finds logged certificates for a domain. CrtSh is the built-in
// implementation; others (a self-hosted index, a commercial API) can be
// plugged in.
type Searcher interface {
	Search(ctx context.Context, domain string, includeSubdomains bool) ([]Cert, error)
}

// CrtSh searches the crt.sh database through its JSON output.
//
// crt.sh is a free community service run by Sectigo without an SLA. Its
// JSON output is not a documented API, large queries regularly fail with
// HTTP 502/503 or time out, and abusive clients get rate limited. CrtSh
// therefore spaces requests by MinInterval, retries temporary failures with
// exponential backoff and jitter, and honours Retry-After.
type CrtSh struct {
	// BaseURL defaults to https://crt.sh.
	BaseURL string
	// Client defaults to an http.Client with a 90 second timeout.
	Client *http.Client
	// UserAgent is sent with every request.
	UserAgent string
	// Retry configures retries of failed requests.
	Retry Retry
	// MinInterval is the minimum time between two requests (default 5s;
	// negative disables pacing).
	MinInterval time.Duration
	// ExcludeExpired asks crt.sh to omit expired certificates.
	ExcludeExpired bool

	mu    sync.Mutex
	last  time.Time
	sleep func(context.Context, time.Duration) error
}

var defaultCrtShClient = &http.Client{Timeout: 90 * time.Second}

type crtshEntry struct {
	ID             int64  `json:"id"`
	IssuerName     string `json:"issuer_name"`
	CommonName     string `json:"common_name"`
	NameValue      string `json:"name_value"`
	EntryTimestamp string `json:"entry_timestamp"`
	NotBefore      string `json:"not_before"`
	NotAfter       string `json:"not_after"`
	SerialNumber   string `json:"serial_number"`
}

// Search returns the certificates crt.sh knows for domain (and its
// subdomains when includeSubdomains is set), one entry per serial number,
// newest first. Precertificate and certificate entries are merged.
func (c *CrtSh) Search(ctx context.Context, domain string, includeSubdomains bool) ([]Cert, error) {
	domain, err := NormalizeDomain(domain)
	if err != nil {
		return nil, err
	}
	queries := []string{domain}
	if includeSubdomains {
		queries = append(queries, "%."+domain)
	}
	byKey := make(map[string]*Cert)
	for _, q := range queries {
		entries, err := c.query(ctx, q)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			cert, err := e.toCert()
			if err != nil {
				return nil, fmt.Errorf("crt.sh entry %d: %w", e.ID, err)
			}
			if prev, ok := byKey[cert.Key]; ok {
				mergeCert(prev, cert)
				continue
			}
			byKey[cert.Key] = &cert
		}
	}
	out := make([]Cert, 0, len(byKey))
	for _, cert := range byKey {
		out = append(out, *cert)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].NotBefore.Equal(out[j].NotBefore) {
			return out[i].NotBefore.After(out[j].NotBefore)
		}
		return out[i].Key < out[j].Key
	})
	return out, nil
}

// mergeCert folds a second entry for the same serial into prev: names are
// united and the earliest log time and lowest crt.sh ID are kept.
func mergeCert(prev *Cert, next Cert) {
	names := append(append([]string(nil), prev.DNSNames...), next.DNSNames...)
	sort.Strings(names)
	prev.DNSNames = slices.Compact(names)
	if !next.LoggedAt.IsZero() && (prev.LoggedAt.IsZero() || next.LoggedAt.Before(prev.LoggedAt)) {
		prev.LoggedAt = next.LoggedAt
	}
	if a, errA := strconv.ParseInt(prev.SourceID, 10, 64); errA == nil {
		if b, errB := strconv.ParseInt(next.SourceID, 10, 64); errB == nil && b < a {
			prev.SourceID = next.SourceID
		}
	}
}

func (c *CrtSh) query(ctx context.Context, q string) ([]crtshEntry, error) {
	base := strings.TrimSuffix(c.BaseURL, "/")
	if base == "" {
		base = "https://crt.sh"
	}
	params := url.Values{"q": {q}, "output": {"json"}}
	if c.ExcludeExpired {
		params.Set("exclude", "expired")
	}
	u := base + "/?" + params.Encode()

	if err := c.pace(ctx); err != nil {
		return nil, err
	}
	client := c.Client
	if client == nil {
		client = defaultCrtShClient
	}
	f := &fetcher{
		client:    client,
		userAgent: c.UserAgent,
		retry:     c.Retry,
		maxBody:   256 << 20,
		sleep:     c.sleep,
	}
	var entries []crtshEntry
	if err := f.getJSON(ctx, u, &entries); err != nil {
		return nil, fmt.Errorf("crt.sh query %q: %w", q, err)
	}
	return entries, nil
}

// pace waits until MinInterval has passed since the previous request.
func (c *CrtSh) pace(ctx context.Context) error {
	interval := c.MinInterval
	if interval == 0 {
		interval = 5 * time.Second
	}
	c.mu.Lock()
	wait := time.Duration(0)
	if interval > 0 && !c.last.IsZero() {
		wait = time.Until(c.last.Add(interval))
	}
	c.last = time.Now().Add(max(wait, 0))
	c.mu.Unlock()
	sleep := c.sleep
	if sleep == nil {
		sleep = sleepCtx
	}
	return sleep(ctx, wait)
}

// crt.sh timestamps are UTC without a zone designator.
func parseCrtShTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	for _, layout := range []string{"2006-01-02T15:04:05.999999999", "2006-01-02T15:04:05", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognised timestamp %q", s)
}

func (e crtshEntry) toCert() (Cert, error) {
	notBefore, err := parseCrtShTime(e.NotBefore)
	if err != nil {
		return Cert{}, err
	}
	notAfter, err := parseCrtShTime(e.NotAfter)
	if err != nil {
		return Cert{}, err
	}
	logged, err := parseCrtShTime(e.EntryTimestamp)
	if err != nil {
		return Cert{}, err
	}
	var names []string
	for _, n := range strings.Split(e.NameValue, "\n") {
		if n = strings.ToLower(strings.TrimSpace(n)); n != "" {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	return Cert{
		Key:        NormalizeSerial(e.SerialNumber),
		Serial:     e.SerialNumber,
		Issuer:     e.IssuerName,
		CommonName: e.CommonName,
		DNSNames:   slices.Compact(names),
		NotBefore:  notBefore,
		NotAfter:   notAfter,
		LoggedAt:   logged,
		Source:     "crt.sh",
		SourceID:   strconv.FormatInt(e.ID, 10),
	}, nil
}

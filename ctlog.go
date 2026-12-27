package ctwatch

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// LogClient reads an RFC 6962 Certificate Transparency log through its
// get-sth and get-entries endpoints.
//
// Signed tree heads are not verified: the client trusts the log's HTTPS
// endpoint. That is enough to notice new certificates, but it does not
// detect a log that misbehaves on purpose.
type LogClient struct {
	// URL is the log prefix, such as https://ct.example.net/2026h1/
	// (without the trailing ct/v1/).
	URL string
	// Client defaults to an http.Client with a 60 second timeout.
	Client *http.Client
	// UserAgent is sent with every request.
	UserAgent string
	// BatchSize is the number of entries requested per get-entries call
	// (default 256). Logs may return fewer.
	BatchSize uint64
	// Retry configures retries of failed requests.
	Retry Retry

	sleep func(context.Context, time.Duration) error
}

var defaultLogClient = &http.Client{Timeout: 60 * time.Second}

// STH is a signed tree head (without the signature fields).
type STH struct {
	TreeSize  uint64 `json:"tree_size"`
	Timestamp uint64 `json:"timestamp"`
	RootHash  string `json:"sha256_root_hash"`
}

// LogEntry is one raw entry from get-entries.
type LogEntry struct {
	Index     uint64
	LeafInput []byte
	ExtraData []byte
}

func (l *LogClient) fetcher() *fetcher {
	client := l.Client
	if client == nil {
		client = defaultLogClient
	}
	return &fetcher{client: client, userAgent: l.UserAgent, retry: l.Retry, maxBody: 64 << 20, sleep: l.sleep}
}

func (l *LogClient) endpoint(path string) string {
	return strings.TrimSuffix(l.URL, "/") + "/ct/v1/" + path
}

// GetSTH returns the current tree head.
func (l *LogClient) GetSTH(ctx context.Context) (STH, error) {
	var sth STH
	if err := l.fetcher().getJSON(ctx, l.endpoint("get-sth"), &sth); err != nil {
		return STH{}, err
	}
	return sth, nil
}

// GetEntries returns entries start..end (inclusive). Logs may return fewer
// entries than requested, but at least one.
func (l *LogClient) GetEntries(ctx context.Context, start, end uint64) ([]LogEntry, error) {
	if end < start {
		return nil, fmt.Errorf("invalid range %d-%d", start, end)
	}
	u := l.endpoint("get-entries") + "?start=" + strconv.FormatUint(start, 10) + "&end=" + strconv.FormatUint(end, 10)
	var resp struct {
		Entries []struct {
			LeafInput []byte `json:"leaf_input"`
			ExtraData []byte `json:"extra_data"`
		} `json:"entries"`
	}
	if err := l.fetcher().getJSON(ctx, u, &resp); err != nil {
		return nil, err
	}
	if len(resp.Entries) == 0 {
		return nil, fmt.Errorf("get-entries %d-%d returned no entries", start, end)
	}
	if uint64(len(resp.Entries)) > end-start+1 {
		return nil, fmt.Errorf("get-entries %d-%d returned %d entries", start, end, len(resp.Entries))
	}
	out := make([]LogEntry, len(resp.Entries))
	for i, e := range resp.Entries {
		out[i] = LogEntry{Index: start + uint64(i), LeafInput: e.LeafInput, ExtraData: e.ExtraData}
	}
	return out, nil
}

// Scan reads entries from..to-1 in batches and calls fn for each one with
// the parsed leaf, or with the parse error for entries that cannot be
// parsed. It returns the index of the next entry to read, which equals to
// unless fn or a request fails.
func (l *LogClient) Scan(ctx context.Context, from, to uint64, fn func(index uint64, leaf *Leaf, err error) error) (uint64, error) {
	batch := l.BatchSize
	if batch == 0 {
		batch = 256
	}
	next := from
	for next < to {
		end := min(next+batch, to) - 1
		entries, err := l.GetEntries(ctx, next, end)
		if err != nil {
			return next, err
		}
		for _, e := range entries {
			leaf, perr := ParseLeaf(e.LeafInput)
			if err := fn(e.Index, leaf, perr); err != nil {
				return e.Index, err
			}
		}
		next += uint64(len(entries))
	}
	return next, nil
}

// Leaf is a parsed MerkleTreeLeaf (RFC 6962 section 3.4).
type Leaf struct {
	// Timestamp is when the log accepted the entry.
	Timestamp time.Time
	// Precert is true for precert_entry leaves.
	Precert bool
	// Certificate is the logged certificate. For precertificates it is
	// built from the TBSCertificate, so the signature is not meaningful.
	Certificate *x509.Certificate
}

// ParseLeaf decodes the leaf_input of a log entry.
func ParseLeaf(data []byte) (*Leaf, error) {
	r := reader{data: data}
	version, leafType := r.u8(), r.u8()
	if r.err == nil && (version != 0 || leafType != 0) {
		return nil, fmt.Errorf("unsupported leaf version %d / type %d", version, leafType)
	}
	millis := r.u64()
	entryType := r.u16()
	if r.err != nil {
		return nil, r.err
	}
	leaf := &Leaf{Timestamp: time.UnixMilli(int64(millis)).UTC()}
	var der []byte
	switch entryType {
	case 0: // x509_entry
		der = r.vec24()
	case 1: // precert_entry
		r.skip(32) // issuer_key_hash
		tbs := r.vec24()
		if r.err != nil {
			return nil, r.err
		}
		var err error
		der, err = certificateFromTBS(tbs)
		if err != nil {
			return nil, err
		}
		leaf.Precert = true
	default:
		return nil, fmt.Errorf("unknown log entry type %d", entryType)
	}
	_ = r.vec16() // CtExtensions
	if r.err != nil {
		return nil, r.err
	}
	if len(r.data) != 0 {
		return nil, errors.New("trailing data after the leaf")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	leaf.Certificate = cert
	return leaf, nil
}

// certificateFromTBS wraps a precertificate's TBSCertificate into a
// Certificate structure so that crypto/x509 can parse it. The outer
// signature algorithm must repeat the one inside the TBSCertificate; the
// signature itself is a placeholder.
func certificateFromTBS(tbs []byte) ([]byte, error) {
	var head struct {
		Version int `asn1:"optional,explicit,default:0,tag:0"`
		Serial  asn1.RawValue
		SigAlg  asn1.RawValue
	}
	rest, err := asn1.Unmarshal(tbs, &head)
	if err != nil {
		return nil, fmt.Errorf("parse precertificate TBSCertificate: %w", err)
	}
	if len(rest) != 0 {
		return nil, errors.New("trailing data after the precertificate TBSCertificate")
	}
	return asn1.Marshal(struct {
		TBS    asn1.RawValue
		SigAlg asn1.RawValue
		Sig    asn1.BitString
	}{
		TBS:    asn1.RawValue{FullBytes: tbs},
		SigAlg: asn1.RawValue{FullBytes: head.SigAlg.FullBytes},
		Sig:    asn1.BitString{Bytes: []byte{0}, BitLength: 8},
	})
}

// reader decodes TLS presentation-language structures.
type reader struct {
	data []byte
	err  error
}

var errShortLeaf = errors.New("truncated log entry")

func (r *reader) take(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || len(r.data) < n {
		r.err = errShortLeaf
		return nil
	}
	b := r.data[:n]
	r.data = r.data[n:]
	return b
}

func (r *reader) skip(n int) { r.take(n) }

func (r *reader) u8() uint8 {
	if b := r.take(1); b != nil {
		return b[0]
	}
	return 0
}

func (r *reader) u16() uint16 {
	if b := r.take(2); b != nil {
		return binary.BigEndian.Uint16(b)
	}
	return 0
}

func (r *reader) u64() uint64 {
	if b := r.take(8); b != nil {
		return binary.BigEndian.Uint64(b)
	}
	return 0
}

func (r *reader) vec16() []byte {
	return r.take(int(r.u16()))
}

func (r *reader) vec24() []byte {
	b := r.take(3)
	if b == nil {
		return nil
	}
	return r.take(int(b[0])<<16 | int(b[1])<<8 | int(b[2]))
}

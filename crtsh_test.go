package ctwatch

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeCrtSh emulates the crt.sh JSON output. Responses are keyed by the q
// parameter; failures can be queued per query.
type fakeCrtSh struct {
	mu        sync.Mutex
	responses map[string]string
	failures  map[string][]int
	requests  []string
	userAgent string
}

func (f *fakeCrtSh) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	q := r.URL.Query()
	f.requests = append(f.requests, r.URL.RawQuery)
	f.userAgent = r.Header.Get("User-Agent")
	if q.Get("output") != "json" {
		http.Error(w, "html not supported", http.StatusBadRequest)
		return
	}
	key := q.Get("q")
	if queue := f.failures[key]; len(queue) > 0 {
		f.failures[key] = queue[1:]
		if queue[0] == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "7")
		}
		if queue[0] == 0 {
			// Truncated body, as when crt.sh times out mid-response.
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `[{"id": 1, "issuer_na`)
			return
		}
		http.Error(w, "upstream trouble", queue[0])
		return
	}
	body, ok := f.responses[key]
	if !ok {
		body = "[]"
	}
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, body)
}

type sleepRecorder struct {
	mu     sync.Mutex
	sleeps []time.Duration
}

func (s *sleepRecorder) sleep(ctx context.Context, d time.Duration) error {
	s.mu.Lock()
	s.sleeps = append(s.sleeps, d)
	s.mu.Unlock()
	return ctx.Err()
}

const crtshApex = `[
  {"issuer_ca_id": 1, "issuer_name": "C=US, O=Example Test PKI, CN=Test CA R1", "common_name": "example.com",
   "name_value": "example.com\nwww.example.com", "id": 1002, "entry_timestamp": "2026-11-01T10:00:00.123",
   "not_before": "2026-11-01T09:00:00", "not_after": "2027-01-30T09:00:00", "serial_number": "04aa", "result_count": 2},
  {"issuer_ca_id": 1, "issuer_name": "C=US, O=Example Test PKI, CN=Test CA R1", "common_name": "example.com",
   "name_value": "example.com\nwww.example.com", "id": 1001, "entry_timestamp": "2026-11-01T09:59:00.5",
   "not_before": "2026-11-01T09:00:00", "not_after": "2027-01-30T09:00:00", "serial_number": "04AA", "result_count": 2}
]`

const crtshWildcard = `[
  {"issuer_name": "C=US, O=Example Test PKI, CN=Test CA R1", "common_name": "api.example.com",
   "name_value": "api.example.com", "id": 2001, "entry_timestamp": "2026-12-01T00:00:00",
   "not_before": "2026-12-01T00:00:00", "not_after": "2027-03-01T00:00:00", "serial_number": "0bb1"},
  {"issuer_name": "C=US, O=Example Test PKI, CN=Test CA R1", "common_name": "example.com",
   "name_value": "Example.com\nmail.example.com", "id": 1003, "entry_timestamp": "2026-11-01T10:01:00",
   "not_before": "2026-11-01T09:00:00", "not_after": "2027-01-30T09:00:00", "serial_number": "4aa"}
]`

func newTestCrtSh(t *testing.T, f *fakeCrtSh) (*CrtSh, *sleepRecorder) {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	rec := &sleepRecorder{}
	return &CrtSh{BaseURL: srv.URL + "/", UserAgent: "ctwatch-test", Client: srv.Client(), sleep: rec.sleep}, rec
}

func TestCrtShSearchMergesEntries(t *testing.T) {
	f := &fakeCrtSh{responses: map[string]string{"example.com": crtshApex, "%.example.com": crtshWildcard}}
	c, rec := newTestCrtSh(t, f)
	c.ExcludeExpired = true
	certs, err := c.Search(context.Background(), "Example.com", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 2 {
		t.Fatalf("got %d certificates, want 2: %+v", len(certs), certs)
	}
	// Newest first.
	if certs[0].Key != "bb1" || certs[1].Key != "4aa" {
		t.Fatalf("order/keys: %s, %s", certs[0].Key, certs[1].Key)
	}
	merged := certs[1]
	if got := strings.Join(merged.DNSNames, ","); got != "example.com,mail.example.com,www.example.com" {
		t.Errorf("merged names %q", got)
	}
	if merged.SourceID != "1001" || merged.Source != "crt.sh" {
		t.Errorf("source %s %s", merged.Source, merged.SourceID)
	}
	wantLogged := time.Date(2026, 11, 1, 9, 59, 0, 500_000_000, time.UTC)
	if !merged.LoggedAt.Equal(wantLogged) {
		t.Errorf("logged at %v, want %v", merged.LoggedAt, wantLogged)
	}
	if merged.NotAfter != time.Date(2027, 1, 30, 9, 0, 0, 0, time.UTC) {
		t.Errorf("not after %v", merged.NotAfter)
	}
	if merged.IssuerShort() != "Test CA R1 (Example Test PKI)" {
		t.Errorf("issuer %q", merged.IssuerShort())
	}
	if len(f.requests) != 2 || !strings.Contains(f.requests[0], "exclude=expired") {
		t.Errorf("requests %v", f.requests)
	}
	if f.userAgent != "ctwatch-test" {
		t.Errorf("user agent %q", f.userAgent)
	}
	// The second request waits for MinInterval (default 5s).
	if len(rec.sleeps) != 2 || rec.sleeps[0] != 0 || rec.sleeps[1] <= 4*time.Second || rec.sleeps[1] > 5*time.Second {
		t.Errorf("pacing sleeps %v", rec.sleeps)
	}
}

func TestCrtShWithoutSubdomains(t *testing.T) {
	f := &fakeCrtSh{responses: map[string]string{"example.com": crtshApex}}
	c, _ := newTestCrtSh(t, f)
	certs, err := c.Search(context.Background(), "example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 1 || len(f.requests) != 1 || strings.Contains(f.requests[0], "exclude") {
		t.Fatalf("certs %d, requests %v", len(certs), f.requests)
	}
}

func TestCrtShRetriesTemporaryFailures(t *testing.T) {
	f := &fakeCrtSh{
		responses: map[string]string{"example.com": crtshApex},
		failures:  map[string][]int{"example.com": {http.StatusBadGateway, http.StatusTooManyRequests, 0}},
	}
	c, rec := newTestCrtSh(t, f)
	c.Retry = Retry{MaxAttempts: 4, BaseDelay: time.Second, MaxDelay: 10 * time.Second}
	certs, err := c.Search(context.Background(), "example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 1 || len(f.requests) != 4 {
		t.Fatalf("certs %d after %d requests", len(certs), len(f.requests))
	}
	// sleeps: pacing (0), backoff after 502 (1s..1.5s), Retry-After 7s,
	// backoff after the truncated body (4s..6s).
	if len(rec.sleeps) != 4 {
		t.Fatalf("sleeps %v", rec.sleeps)
	}
	if d := rec.sleeps[1]; d < time.Second || d > 1500*time.Millisecond {
		t.Errorf("first backoff %v", d)
	}
	if rec.sleeps[2] != 7*time.Second {
		t.Errorf("Retry-After not honoured: %v", rec.sleeps[2])
	}
	if d := rec.sleeps[3]; d < 4*time.Second || d > 6*time.Second {
		t.Errorf("third backoff %v", d)
	}
}

func TestCrtShGivesUp(t *testing.T) {
	f := &fakeCrtSh{failures: map[string][]int{"example.com": {503, 503, 503}}}
	c, _ := newTestCrtSh(t, f)
	c.Retry = Retry{MaxAttempts: 3}
	_, err := c.Search(context.Background(), "example.com", false)
	var httpErr *HTTPError
	if !errors.As(err, &httpErr) || httpErr.StatusCode != 503 || !strings.Contains(err.Error(), "giving up after 3 attempts") {
		t.Fatalf("err = %v", err)
	}
}

func TestCrtShDoesNotRetryClientErrors(t *testing.T) {
	f := &fakeCrtSh{failures: map[string][]int{"example.com": {404, 404}}}
	c, _ := newTestCrtSh(t, f)
	_, err := c.Search(context.Background(), "example.com", false)
	if err == nil || len(f.requests) != 1 {
		t.Fatalf("err %v after %d requests", err, len(f.requests))
	}
}

func TestCrtShRejectsBadInput(t *testing.T) {
	c := &CrtSh{BaseURL: "http://127.0.0.1:1"}
	if _, err := c.Search(context.Background(), "not a domain", true); err == nil {
		t.Error("invalid domain accepted")
	}
	f := &fakeCrtSh{responses: map[string]string{"example.com": `[{"id": 5, "not_before": "yesterday"}]`}}
	c, _ = newTestCrtSh(t, f)
	if _, err := c.Search(context.Background(), "example.com", false); err == nil || !strings.Contains(err.Error(), "entry 5") {
		t.Errorf("bad timestamp: err = %v", err)
	}
}

func TestCrtShHonoursContext(t *testing.T) {
	f := &fakeCrtSh{failures: map[string][]int{"example.com": {502, 502, 502, 502}}}
	c, _ := newTestCrtSh(t, f)
	ctx, cancel := context.WithCancel(context.Background())
	c.sleep = func(context.Context, time.Duration) error {
		cancel()
		return context.Canceled
	}
	_, err := c.Search(ctx, "example.com", false)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestRetryDelay(t *testing.T) {
	r := Retry{}.withDefaults()
	if r.MaxAttempts != 5 || r.BaseDelay != 5*time.Second || r.MaxDelay != 2*time.Minute {
		t.Fatalf("defaults %+v", r)
	}
	for attempt := 1; attempt < 70; attempt++ {
		if d := r.delay(attempt, 0); d <= 0 || d > r.MaxDelay {
			t.Fatalf("delay(%d) = %v", attempt, d)
		}
	}
	if d := r.delay(1, time.Hour); d != r.MaxDelay {
		t.Errorf("Retry-After not capped: %v", d)
	}
	if parseRetryAfter("12") != 12*time.Second || parseRetryAfter("soon") != 0 || parseRetryAfter("") != 0 {
		t.Error("parseRetryAfter")
	}
}

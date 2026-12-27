package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func runCLI(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(context.Background(), args, &out, &errOut)
	return code, out.String(), errOut.String()
}

// crtshServer emulates crt.sh; entries can be changed between runs.
type crtshServer struct {
	mu      sync.Mutex
	entries map[string]string
}

func (s *crtshServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	body, ok := s.entries[r.URL.Query().Get("q")]
	if !ok {
		body = "[]"
	}
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, body)
}

func (s *crtshServer) set(q, body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries[q] = body
}

func crtshEntry(id int, serial, names string, notBefore, notAfter time.Time) string {
	return fmt.Sprintf(`{"id": %d, "issuer_name": "C=US, O=Example Test PKI, CN=Test CA R1", "common_name": %q,
		"name_value": %q, "entry_timestamp": %q, "not_before": %q, "not_after": %q, "serial_number": %q}`,
		id, strings.Split(names, "\n")[0], names, notBefore.Format("2006-01-02T15:04:05"),
		notBefore.Format("2006-01-02T15:04:05"), notAfter.Format("2006-01-02T15:04:05"), serial)
}

func TestUsage(t *testing.T) {
	if code, _, errOut := runCLI(t); code != exitUsage || !strings.Contains(errOut, "Usage:") {
		t.Errorf("no args: %d %q", code, errOut)
	}
	if code, _, _ := runCLI(t, "frobnicate"); code != exitUsage {
		t.Errorf("unknown command: %d", code)
	}
	if code, out, _ := runCLI(t, "version"); code != exitOK || !strings.HasPrefix(out, "ctwatch ") {
		t.Errorf("version: %d %q", code, out)
	}
	if code, out, _ := runCLI(t, "help"); code != exitOK || !strings.Contains(out, "ctwatch once") {
		t.Errorf("help: %d", code)
	}
	if code, _, _ := runCLI(t, "once"); code != exitUsage {
		t.Errorf("once without domain: %d", code)
	}
	if code, _, errOut := runCLI(t, "once", "not a domain"); code != exitUsage || !strings.Contains(errOut, "not a domain") {
		t.Errorf("once with bad domain: %d %q", code, errOut)
	}
	if code, _, _ := runCLI(t, "once", "-h"); code != exitOK {
		t.Errorf("once -h: %d", code)
	}
	if code, _, _ := runCLI(t, "watch"); code != exitUsage {
		t.Errorf("watch without config: %d", code)
	}
	if code, _, _ := runCLI(t, "watch", "-config", "x.json", "-loop", "5s"); code != exitUsage {
		t.Errorf("watch with tiny loop: %d", code)
	}
	if code, _, errOut := runCLI(t, "watch", "-config", filepath.Join(t.TempDir(), "missing.json")); code != exitUsage || errOut == "" {
		t.Errorf("watch with missing config: %d", code)
	}
}

func TestOnceReport(t *testing.T) {
	now := time.Now().UTC()
	srv := &crtshServer{entries: map[string]string{
		"example.com": "[" + crtshEntry(1, "0a01", "example.com\nwww.example.com", now.AddDate(0, 0, -80), now.AddDate(0, 0, 10)) + "]",
		"%.example.com": "[" + crtshEntry(2, "0a02", "api.example.com", now.AddDate(0, 0, -5), now.AddDate(0, 0, 85)) + "," +
			crtshEntry(3, "0a01", "example.com\nwww.example.com", now.AddDate(0, 0, -80), now.AddDate(0, 0, 10)) + "]",
	}}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	code, out, errOut := runCLI(t, "once", "-crtsh-url", ts.URL, "-min-interval", "1ms", "example.com")
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	for _, want := range []string{
		"example.com: 2 certificates from crt.sh (expired certificates excluded)",
		"NOT BEFORE", "api.example.com", "example.com, www.example.com",
		"Test CA R1 (Example Test PKI)",
		"Expiring within 30 days: 1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}

	code, out, _ = runCLI(t, "once", "-json", "-expiring-days", "5", "-crtsh-url", ts.URL, "-min-interval", "1ms", "example.com")
	if code != exitOK {
		t.Fatalf("exit %d", code)
	}
	var report onceReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if len(report.Certificates) != 2 || len(report.Expiring) != 0 || report.Issuers[0].Count != 2 {
		t.Errorf("report %+v", report)
	}
	if report.Certificates[0].DaysLeft < 83 || report.Certificates[0].DaysLeft > 85 {
		t.Errorf("days left %d", report.Certificates[0].DaysLeft)
	}
}

func TestOnceReportsErrors(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "nope", http.StatusForbidden)
	}))
	defer ts.Close()
	code, out, _ := runCLI(t, "once", "-crtsh-url", ts.URL, "-min-interval", "1ms", "-no-subdomains", "example.com")
	if code != exitFailure || !strings.Contains(out, "HTTP 403") {
		t.Errorf("exit %d: %s", code, out)
	}
}

func writeConfig(t *testing.T, dir string, cfg map[string]any) string {
	t.Helper()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "ctwatch.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestWatchWithCrtSh(t *testing.T) {
	now := time.Now().UTC()
	srv := &crtshServer{entries: map[string]string{
		"%.example.com": "[" + crtshEntry(1, "01", "www.example.com", now.AddDate(0, 0, -10), now.AddDate(0, 0, 80)) + "]",
	}}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	var mu sync.Mutex
	var posts []map[string]any
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		data, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(data, &body)
		mu.Lock()
		posts = append(posts, body)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer hook.Close()
	t.Setenv("CTWATCH_TEST_HOOK", hook.URL)

	dir := t.TempDir()
	path := writeConfig(t, dir, map[string]any{
		"domains": []string{"example.com"},
		"crtsh":   map[string]any{"url": ts.URL, "min_interval": "1ms"},
		"webhook": map[string]any{"url": "env:CTWATCH_TEST_HOOK"},
	})

	// First run: baseline only.
	code, out, errOut := runCLI(t, "watch", "-config", path)
	if code != exitOK || out != "" || !strings.Contains(errOut, "baseline of 1 certificates") {
		t.Fatalf("first run: %d %q %q", code, out, errOut)
	}
	if _, err := os.Stat(filepath.Join(dir, "ctwatch-state.json")); err != nil {
		t.Fatalf("state file: %v", err)
	}

	// Nothing new.
	if code, out, _ := runCLI(t, "watch", "-config", path); code != exitOK || out != "" {
		t.Fatalf("second run: %d %q", code, out)
	}

	// A new certificate appears (plus one for an unrelated name and one
	// that expired long ago).
	srv.set("%.example.com", "["+crtshEntry(1, "01", "www.example.com", now.AddDate(0, 0, -10), now.AddDate(0, 0, 80))+","+
		crtshEntry(2, "02", "shop.example.com", now.AddDate(0, 0, -1), now.AddDate(0, 0, 89))+","+
		crtshEntry(3, "03", "unrelated.example.org", now.AddDate(0, 0, -1), now.AddDate(0, 0, 89))+","+
		crtshEntry(4, "04", "old.example.com", now.AddDate(-1, 0, 0), now.AddDate(0, -9, 0))+"]")

	code, out, errOut = runCLI(t, "watch", "-config", path, "-json", "-dry-run")
	if code != exitOK {
		t.Fatalf("dry run: %d %s", code, errOut)
	}
	if strings.Count(out, "\n") != 1 || !strings.Contains(out, `"shop.example.com"`) {
		t.Fatalf("dry run output %q", out)
	}
	mu.Lock()
	if len(posts) != 0 {
		t.Error("dry run called the webhook")
	}
	mu.Unlock()

	code, out, _ = runCLI(t, "watch", "-config", path)
	if code != exitOK || !strings.HasPrefix(out, "New certificate for shop.example.com") {
		t.Fatalf("third run: %d %q", code, out)
	}
	mu.Lock()
	if len(posts) != 1 || !strings.Contains(fmt.Sprint(posts[0]["text"]), "shop.example.com") {
		t.Errorf("webhook posts %v", posts)
	}
	mu.Unlock()

	// Reported once only.
	if code, out, _ := runCLI(t, "watch", "-config", path); code != exitOK || out != "" {
		t.Fatalf("fourth run: %d %q", code, out)
	}
}

func TestWatchConfigValidation(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]map[string]any{
		"unknown field":  {"domains": []string{"example.com"}, "domian": "x"},
		"no source":      {"patterns": []string{"*shop*.example.net"}},
		"bad interval":   {"domains": []string{"example.com"}, "crtsh": map[string]any{"min_interval": "fast"}},
		"bad log":        {"domains": []string{"example.com"}, "logs": []map[string]any{{"url": "ftp://x"}}},
		"empty hook env": {"domains": []string{"example.com"}, "webhook": map[string]any{"url": "env:CTWATCH_UNSET_VARIABLE"}},
		"bad domain":     {"domains": []string{"exa mple.com"}},
	}
	for name, cfg := range cases {
		path := writeConfig(t, dir, cfg)
		if code, _, errOut := runCLI(t, "watch", "-config", path); code != exitUsage || errOut == "" {
			t.Errorf("%s: exit %d %q", name, code, errOut)
		}
	}
}

func TestExampleConfigIsValid(t *testing.T) {
	code, out, _ := runCLI(t, "example-config")
	if code != exitOK {
		t.Fatal(code)
	}
	path := filepath.Join(t.TempDir(), "example.json")
	if err := os.WriteFile(path, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CTWATCH_WEBHOOK_URL", "https://chat.example.net/hooks/x")
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.matcher(); err != nil {
		t.Fatal(err)
	}
	if !cfg.crtshEnabled() || len(cfg.Logs) != 1 || cfg.StateFile != filepath.Join(filepath.Dir(path), "ctwatch-state.json") {
		t.Errorf("config %+v", cfg)
	}
}

// --- CT log emulation -------------------------------------------------

type testLog struct {
	mu     sync.Mutex
	leaves [][]byte
}

func (l *testLog) add(leaf []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.leaves = append(l.leaves, leaf)
}

func (l *testLog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	l.mu.Lock()
	defer l.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch {
	case strings.HasSuffix(r.URL.Path, "/ct/v1/get-sth"):
		fmt.Fprintf(w, `{"tree_size": %d, "timestamp": 1, "sha256_root_hash": "", "tree_head_signature": ""}`, len(l.leaves))
	case strings.HasSuffix(r.URL.Path, "/ct/v1/get-entries"):
		start, _ := strconv.Atoi(r.URL.Query().Get("start"))
		end, _ := strconv.Atoi(r.URL.Query().Get("end"))
		if start >= len(l.leaves) || end < start {
			http.Error(w, "bad range", http.StatusBadRequest)
			return
		}
		end = min(end, len(l.leaves)-1)
		var entries []map[string][]byte
		for i := start; i <= end; i++ {
			entries = append(entries, map[string][]byte{"leaf_input": l.leaves[i], "extra_data": {}})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"entries": entries})
	default:
		http.NotFound(w, r)
	}
}

func issueLeaf(t *testing.T, serial int64, names ...string) []byte {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), DNSNames: names,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(90 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf := []byte{0, 0}
	leaf = binary.BigEndian.AppendUint64(leaf, uint64(now.UnixMilli()))
	leaf = append(leaf, 0, 0, byte(len(der)>>16), byte(len(der)>>8), byte(len(der)))
	leaf = append(leaf, der...)
	return append(leaf, 0, 0)
}

func TestWatchTailsLogsWithLookalikes(t *testing.T) {
	log := &testLog{}
	log.add(issueLeaf(t, 1, "www.example.com")) // before the first run: not reported
	ts := httptest.NewServer(log)
	defer ts.Close()

	dir := t.TempDir()
	path := writeConfig(t, dir, map[string]any{
		"domains":   []string{"example.com"},
		"crtsh":     map[string]any{"enabled": false},
		"lookalike": map[string]any{"enabled": true},
		"logs":      []map[string]any{{"url": ts.URL + "/test-log/"}},
	})
	if code, out, errOut := runCLI(t, "watch", "-config", path); code != exitOK || out != "" {
		t.Fatalf("first run: %d %q %q", code, out, errOut)
	}

	log.add(issueLeaf(t, 2, "api.example.com"))
	log.add(issueLeaf(t, 3, "examp1e.com", "www.examp1e.com"))
	log.add(issueLeaf(t, 4, "www.unrelated.org"))
	log.add([]byte{0, 0, 9})

	code, out, errOut := runCLI(t, "watch", "-config", path, "-json")
	if code != exitOK {
		t.Fatalf("second run: %d %s", code, errOut)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 events, got %q", out)
	}
	var lookalike struct {
		Cert struct {
			Source   string `json:"source"`
			SourceID string `json:"source_id"`
		} `json:"cert"`
		Matches []struct {
			Name string `json:"name"`
			Rule string `json:"rule"`
		} `json:"matches"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &lookalike); err != nil {
		t.Fatal(err)
	}
	if lookalike.Cert.SourceID != "2" || !strings.HasSuffix(lookalike.Cert.Source, "/test-log/") ||
		len(lookalike.Matches) != 2 || lookalike.Matches[0].Rule != "lookalike:confusable" {
		t.Errorf("look-alike event %+v", lookalike)
	}
	if !strings.Contains(errOut, "skipped 1 entries") {
		t.Errorf("stderr %q", errOut)
	}

	// The position is saved: nothing is reported twice.
	if code, out, _ := runCLI(t, "watch", "-config", path); code != exitOK || out != "" {
		t.Fatalf("third run: %d %q", code, out)
	}
}

package ctwatch

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type hookRecorder struct {
	mu       sync.Mutex
	bodies   []map[string]any
	statuses []int
}

func (h *hookRecorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	data, _ := io.ReadAll(r.Body)
	var body map[string]any
	if r.Header.Get("Content-Type") != "application/json" || json.Unmarshal(data, &body) != nil {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	h.bodies = append(h.bodies, body)
	status := http.StatusNoContent
	if len(h.statuses) > 0 {
		status, h.statuses = h.statuses[0], h.statuses[1:]
	}
	if status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "2")
	}
	w.WriteHeader(status)
}

func testEvent(name string, lookalike bool) Event {
	rule := "domain"
	if lookalike {
		rule = "lookalike:typo"
	}
	return Event{
		Cert: Cert{
			Key: "1", Issuer: "C=US, O=Example Test PKI, CN=Test CA R1",
			DNSNames:  []string{name, "other.example.org"},
			NotBefore: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
			NotAfter:  time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC),
			Source:    "crt.sh", SourceID: "123",
		},
		Matches: []Match{{Name: name, Rule: rule, Target: "example.com"}},
	}
}

func TestEventSummary(t *testing.T) {
	got := testEvent("www.example.com", false).Summary()
	want := "New certificate for www.example.com (+1 other names), issuer Test CA R1 (Example Test PKI), valid 2026-12-01 to 2027-03-01, crt.sh 123"
	if got != want {
		t.Errorf("Summary() =\n%s\nwant\n%s", got, want)
	}
	e := testEvent("exampel.com", true)
	e.Cert.Precert = true
	if s := e.Summary(); !strings.HasPrefix(s, "Look-alike certificate (precertificate) for exampel.com") {
		t.Errorf("Summary() = %s", s)
	}
}

func TestWebhookFormats(t *testing.T) {
	for url, want := range map[string]string{
		"https://hooks.slack.com/services/T000/B000/XXXX": "slack",
		"https://discord.com/api/webhooks/1/abc":          "discord",
		"https://ptb.discord.com/api/webhooks/1/abc":      "discord",
		"https://chat.example.net/hooks/abc":              "generic",
	} {
		if got := (&Webhook{URL: url}).format(); got != want {
			t.Errorf("format(%s) = %s, want %s", url, got, want)
		}
	}
	if got := (&Webhook{URL: "https://hooks.slack.com/x", Format: "Discord"}).format(); got != "discord" {
		t.Errorf("explicit format ignored: %s", got)
	}
}

func TestWebhookGenericPayload(t *testing.T) {
	h := &hookRecorder{}
	srv := httptest.NewServer(h)
	defer srv.Close()
	w := &Webhook{URL: srv.URL + "/hook", Client: srv.Client()}
	if err := w.Notify(context.Background(), nil); err != nil || len(h.bodies) != 0 {
		t.Fatalf("empty notify: %v, %d posts", err, len(h.bodies))
	}
	events := []Event{testEvent("www.example.com", false), testEvent("exampel.com", true)}
	if err := w.Notify(context.Background(), events); err != nil {
		t.Fatal(err)
	}
	if len(h.bodies) != 1 {
		t.Fatalf("%d posts", len(h.bodies))
	}
	body := h.bodies[0]
	text, _ := body["text"].(string)
	content, _ := body["content"].(string)
	if strings.Count(text, "\n") != 1 || text != content {
		t.Errorf("text %q content %q", text, content)
	}
	if list, _ := body["events"].([]any); len(list) != 2 {
		t.Errorf("events %v", body["events"])
	}
}

func TestWebhookDiscordChunks(t *testing.T) {
	h := &hookRecorder{}
	srv := httptest.NewServer(h)
	defer srv.Close()
	w := &Webhook{URL: srv.URL, Format: "discord", Client: srv.Client()}
	var events []Event
	for i := 0; i < 40; i++ {
		events = append(events, testEvent("host.example.com", false))
	}
	if err := w.Notify(context.Background(), events); err != nil {
		t.Fatal(err)
	}
	if len(h.bodies) < 2 {
		t.Fatalf("expected several messages, got %d", len(h.bodies))
	}
	total := 0
	for _, b := range h.bodies {
		content, _ := b["content"].(string)
		if len(content) > 2000 {
			t.Errorf("message of %d characters", len(content))
		}
		if _, hasText := b["text"]; hasText {
			t.Error("discord payload has a text field")
		}
		total += strings.Count(content, "\n") + 1
	}
	if total != 40 {
		t.Errorf("%d lines delivered, want 40", total)
	}
}

func TestWebhookRetriesAndErrors(t *testing.T) {
	h := &hookRecorder{statuses: []int{http.StatusTooManyRequests, http.StatusOK}}
	srv := httptest.NewServer(h)
	defer srv.Close()
	rec := &sleepRecorder{}
	w := &Webhook{URL: srv.URL + "/secret-token", Format: "slack", Client: srv.Client(), sleep: rec.sleep}
	if err := w.Notify(context.Background(), []Event{testEvent("a.example.com", false)}); err != nil {
		t.Fatal(err)
	}
	if len(h.bodies) != 2 || len(rec.sleeps) != 1 || rec.sleeps[0] != 2*time.Second {
		t.Errorf("posts %d, sleeps %v", len(h.bodies), rec.sleeps)
	}
	if _, ok := h.bodies[0]["text"]; !ok {
		t.Error("slack payload without text")
	}

	h.statuses = []int{http.StatusBadRequest}
	if err := w.Notify(context.Background(), []Event{testEvent("a.example.com", false)}); err == nil || !strings.Contains(err.Error(), "HTTP 400") {
		t.Errorf("400: %v", err)
	}

	// Connection errors must not leak the secret URL.
	srv.Close()
	w.Retry = Retry{MaxAttempts: 2}
	err := w.Notify(context.Background(), []Event{testEvent("a.example.com", false)})
	if err == nil || strings.Contains(err.Error(), "secret-token") {
		t.Errorf("connection error: %v", err)
	}
}

func TestChunkLines(t *testing.T) {
	long := strings.Repeat("x", 50)
	chunks := chunkLines([]string{"a", "b", long, "c"}, 20)
	if len(chunks) != 3 || chunks[0] != "a\nb" || len(chunks[1]) != 20 || !strings.HasSuffix(chunks[1], "...") || chunks[2] != "c" {
		t.Errorf("chunks %q", chunks)
	}
}

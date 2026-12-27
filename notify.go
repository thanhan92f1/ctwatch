package ctwatch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Event is a newly seen certificate together with the names that matched.
type Event struct {
	Cert    Cert    `json:"cert"`
	Matches []Match `json:"matches"`
}

// Summary returns a one-line description of the event.
func (e Event) Summary() string {
	names := make([]string, 0, len(e.Matches))
	lookalike := false
	for _, m := range e.Matches {
		names = append(names, m.Name)
		if strings.HasPrefix(m.Rule, "lookalike:") {
			lookalike = true
		}
	}
	kind := "New certificate"
	if lookalike {
		kind = "Look-alike certificate"
	}
	if e.Cert.Precert {
		kind += " (precertificate)"
	}
	extra := ""
	if total := len(e.Cert.Names()); total > len(names) {
		extra = fmt.Sprintf(" (+%d other names)", total-len(names))
	}
	return fmt.Sprintf("%s for %s%s, issuer %s, valid %s to %s, %s %s",
		kind, strings.Join(names, ", "), extra, e.Cert.IssuerShort(),
		e.Cert.NotBefore.Format("2006-01-02"), e.Cert.NotAfter.Format("2006-01-02"),
		e.Cert.Source, e.Cert.SourceID)
}

// Webhook posts events as JSON to an incoming-webhook URL.
//
// Format "slack" sends {"text": ...}, "discord" sends {"content": ...}
// (split to respect Discord's 2000 character limit) and "generic" sends
// {"text": ..., "content": ..., "events": [...]}, which Slack- and
// Discord-compatible receivers both accept. "auto" (the default) picks
// slack or discord from the URL host and generic otherwise.
type Webhook struct {
	URL    string
	Format string
	// Client defaults to an http.Client with a 30 second timeout.
	Client *http.Client
	// Retry configures retries of failed posts (429 and 5xx).
	Retry Retry

	sleep func(context.Context, time.Duration) error
}

const discordLimit = 1900

func (w *Webhook) format() string {
	switch strings.ToLower(w.Format) {
	case "slack", "discord", "generic":
		return strings.ToLower(w.Format)
	}
	if u, err := url.Parse(w.URL); err == nil {
		host := strings.ToLower(u.Hostname())
		switch {
		case host == "hooks.slack.com":
			return "slack"
		case host == "discord.com" || host == "discordapp.com" || strings.HasSuffix(host, ".discord.com"):
			return "discord"
		}
	}
	return "generic"
}

// Notify posts the events; nothing is sent when events is empty.
func (w *Webhook) Notify(ctx context.Context, events []Event) error {
	if len(events) == 0 {
		return nil
	}
	lines := make([]string, len(events))
	for i, e := range events {
		lines[i] = e.Summary()
	}
	var payloads []any
	switch w.format() {
	case "slack":
		payloads = append(payloads, map[string]any{"text": strings.Join(lines, "\n")})
	case "discord":
		for _, chunk := range chunkLines(lines, discordLimit) {
			payloads = append(payloads, map[string]any{"content": chunk})
		}
	default:
		text := strings.Join(lines, "\n")
		content := text
		if len(content) > discordLimit {
			content = content[:discordLimit] + "..."
		}
		payloads = append(payloads, map[string]any{"text": text, "content": content, "events": events})
	}
	for _, p := range payloads {
		if err := w.post(ctx, p); err != nil {
			return err
		}
	}
	return nil
}

// chunkLines joins lines into chunks of at most limit bytes; a single
// longer line is truncated.
func chunkLines(lines []string, limit int) []string {
	var chunks []string
	var cur strings.Builder
	for _, line := range lines {
		if len(line) > limit {
			line = line[:limit-3] + "..."
		}
		if cur.Len() > 0 && cur.Len()+1+len(line) > limit {
			chunks = append(chunks, cur.String())
			cur.Reset()
		}
		if cur.Len() > 0 {
			cur.WriteByte('\n')
		}
		cur.WriteString(line)
	}
	if cur.Len() > 0 {
		chunks = append(chunks, cur.String())
	}
	return chunks
}

func (w *Webhook) post(ctx context.Context, payload any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	client := w.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	retry := w.Retry.withDefaults()
	sleep := w.sleep
	if sleep == nil {
		sleep = sleepCtx
	}
	var lastErr error
	for attempt := 1; attempt <= retry.MaxAttempts; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		var retryAfter time.Duration
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				return nil
			}
			lastErr = fmt.Errorf("webhook answered HTTP %d", resp.StatusCode)
			if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode < 500 {
				return lastErr
			}
			retryAfter = parseRetryAfter(resp.Header.Get("Retry-After"))
		} else {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			// The URL of an incoming webhook is a secret: keep it out of errors.
			var urlErr *url.Error
			if errors.As(err, &urlErr) {
				err = urlErr.Err
			}
			lastErr = err
		}
		if attempt < retry.MaxAttempts {
			if err := sleep(ctx, retry.delay(attempt, retryAfter)); err != nil {
				return err
			}
		}
	}
	return fmt.Errorf("webhook: giving up after %d attempts: %w", retry.MaxAttempts, lastErr)
}

package ctwatch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strconv"
	"time"
)

// Retry controls how failed HTTP requests are retried. Network errors,
// HTTP 429 and 5xx responses and truncated JSON are retried with
// exponential backoff and jitter; a Retry-After header is honoured.
type Retry struct {
	// MaxAttempts is the total number of attempts (default 5).
	MaxAttempts int
	// BaseDelay is the delay before the second attempt (default 5s); it
	// doubles for each further attempt.
	BaseDelay time.Duration
	// MaxDelay caps a single delay (default 2m).
	MaxDelay time.Duration
}

func (r Retry) withDefaults() Retry {
	if r.MaxAttempts <= 0 {
		r.MaxAttempts = 5
	}
	if r.BaseDelay <= 0 {
		r.BaseDelay = 5 * time.Second
	}
	if r.MaxDelay <= 0 {
		r.MaxDelay = 2 * time.Minute
	}
	return r
}

// delay returns the wait before attempt number attempt+1.
func (r Retry) delay(attempt int, retryAfter time.Duration) time.Duration {
	if retryAfter > 0 {
		return min(retryAfter, r.MaxDelay)
	}
	d := r.BaseDelay << (attempt - 1)
	if d <= 0 || d > r.MaxDelay {
		d = r.MaxDelay
	}
	// Up to 50% jitter so that several instances do not retry in step.
	if half := int64(d / 2); half > 0 {
		d += time.Duration(rand.Int64N(half))
	}
	return min(d, r.MaxDelay)
}

// HTTPError is returned for unexpected HTTP status codes.
type HTTPError struct {
	URL        string
	StatusCode int
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("GET %s: HTTP %d", e.URL, e.StatusCode)
}

func (e *HTTPError) temporary() bool {
	return e.StatusCode == http.StatusTooManyRequests || e.StatusCode >= 500
}

// sleepCtx waits for d or until ctx is done.
func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func parseRetryAfter(v string) time.Duration {
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		return time.Until(t)
	}
	return 0
}

type fetcher struct {
	client    *http.Client
	userAgent string
	retry     Retry
	maxBody   int64
	sleep     func(context.Context, time.Duration) error
}

// getJSON fetches url and decodes the JSON body into v, retrying temporary
// failures.
func (f *fetcher) getJSON(ctx context.Context, url string, v any) error {
	retry := f.retry.withDefaults()
	sleep := f.sleep
	if sleep == nil {
		sleep = sleepCtx
	}
	var lastErr error
	for attempt := 1; attempt <= retry.MaxAttempts; attempt++ {
		retryAfter, err := f.once(ctx, url, v)
		if err == nil {
			return nil
		}
		lastErr = err
		var httpErr *HTTPError
		if errors.As(err, &httpErr) && !httpErr.temporary() {
			return err
		}
		var tooLarge *bodyTooLargeError
		if errors.As(err, &tooLarge) {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if attempt < retry.MaxAttempts {
			if err := sleep(ctx, retry.delay(attempt, retryAfter)); err != nil {
				return err
			}
		}
	}
	return fmt.Errorf("giving up after %d attempts: %w", retry.MaxAttempts, lastErr)
}

func (f *fetcher) once(ctx context.Context, url string, v any) (time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/json")
	if f.userAgent != "" {
		req.Header.Set("User-Agent", f.userAgent)
	}
	client := f.client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return parseRetryAfter(resp.Header.Get("Retry-After")), &HTTPError{URL: url, StatusCode: resp.StatusCode}
	}
	limit := f.maxBody
	if limit <= 0 {
		limit = 64 << 20
	}
	body := &io.LimitedReader{R: resp.Body, N: limit + 1}
	if err := json.NewDecoder(body).Decode(v); err != nil {
		if body.N <= 0 {
			return 0, &bodyTooLargeError{url: url, limit: limit}
		}
		return 0, fmt.Errorf("GET %s: invalid JSON: %w", url, err)
	}
	return 0, nil
}

type bodyTooLargeError struct {
	url   string
	limit int64
}

func (e *bodyTooLargeError) Error() string {
	return fmt.Sprintf("GET %s: response larger than %d bytes", e.url, e.limit)
}

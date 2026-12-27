package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/thanhan92f1/ctwatch"
)

// expiryGrace is how long after expiry a certificate is still reported and
// remembered in the state file.
const expiryGrace = 30 * 24 * time.Hour

type watcher struct {
	cfg     *config
	matcher *ctwatch.Matcher
	crtsh   *ctwatch.CrtSh
	webhook *ctwatch.Webhook
	asJSON  bool
	dryRun  bool
	stdout  io.Writer
	stderr  io.Writer
}

func runWatch(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "configuration `file` (see \"ctwatch example-config\")")
	loop := fs.Duration("loop", 0, "repeat every `interval` (for example 1h) instead of running once")
	asJSON := fs.Bool("json", false, "print new certificates as JSON lines")
	dryRun := fs.Bool("dry-run", false, "do not save the state file or call the webhook")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: ctwatch watch -config <file> [flags]")
		fmt.Fprintln(stderr, "\nReport certificates not seen before, from crt.sh and/or CT logs.")
		fmt.Fprintln(stderr, "The first run only records a baseline unless report_existing is set.\n\nFlags:")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if *configPath == "" || fs.NArg() != 0 {
		fs.Usage()
		return exitUsage
	}
	if *loop < 0 || (*loop > 0 && *loop < time.Minute) {
		fmt.Fprintln(stderr, "ctwatch: -loop must be at least 1m")
		return exitUsage
	}
	cfg, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "ctwatch: %v\n", err)
		return exitUsage
	}
	matcher, err := cfg.matcher()
	if err != nil {
		fmt.Fprintf(stderr, "ctwatch: %v\n", err)
		return exitUsage
	}
	interval, _ := cfg.minInterval()
	w := &watcher{
		cfg:     cfg,
		matcher: matcher,
		crtsh: &ctwatch.CrtSh{
			BaseURL:        cfg.CrtSh.URL,
			UserAgent:      userAgent(),
			ExcludeExpired: cfg.excludeExpired(),
			MinInterval:    interval,
		},
		asJSON: *asJSON,
		dryRun: *dryRun,
		stdout: stdout,
		stderr: stderr,
	}
	if cfg.Webhook != nil {
		hookURL, _ := cfg.webhookURL()
		w.webhook = &ctwatch.Webhook{URL: hookURL, Format: cfg.Webhook.Format}
	}

	for {
		failed := w.pass(ctx)
		if *loop == 0 {
			if failed {
				return exitFailure
			}
			return exitOK
		}
		select {
		case <-ctx.Done():
			return exitOK
		case <-time.After(*loop):
		}
	}
}

// pass runs every source once and reports whether any of them failed.
func (w *watcher) pass(ctx context.Context) bool {
	state, fresh, err := ctwatch.LoadState(w.cfg.StateFile)
	if err != nil {
		fmt.Fprintf(w.stderr, "ctwatch: %v\n", err)
		return true
	}
	baseline := fresh && !w.cfg.ReportExisting
	now := time.Now().UTC()
	failed := false
	var events []ctwatch.Event
	recorded := 0

	consider := func(cert ctwatch.Cert) {
		if cert.NotAfter.Before(now.Add(-expiryGrace)) {
			return
		}
		matches := w.matcher.MatchNames(cert.Names())
		if len(matches) == 0 {
			return
		}
		if !state.MarkSeen(cert, now) {
			return
		}
		recorded++
		if !baseline {
			events = append(events, ctwatch.Event{Cert: cert, Matches: matches})
		}
	}

	if w.cfg.crtshEnabled() {
		for _, domain := range w.cfg.Domains {
			certs, err := w.crtsh.Search(ctx, domain, w.cfg.includeSubdomains())
			if err != nil {
				fmt.Fprintf(w.stderr, "ctwatch: %v\n", err)
				failed = true
				continue
			}
			for _, c := range certs {
				consider(c)
			}
		}
	}
	for _, lc := range w.cfg.Logs {
		if err := w.scanLog(ctx, lc, state, now, consider); err != nil {
			fmt.Fprintf(w.stderr, "ctwatch: log %s: %v\n", lc.URL, err)
			failed = true
		}
	}

	if baseline {
		fmt.Fprintf(w.stderr, "ctwatch: first run, recorded a baseline of %d certificates; later runs report only new ones\n", recorded)
	}
	for _, e := range events {
		if w.asJSON {
			data, err := json.Marshal(e)
			if err != nil {
				fmt.Fprintf(w.stderr, "ctwatch: %v\n", err)
				failed = true
				continue
			}
			fmt.Fprintf(w.stdout, "%s\n", data)
		} else {
			fmt.Fprintln(w.stdout, e.Summary())
		}
	}
	if w.dryRun {
		return failed
	}
	if w.webhook != nil && len(events) > 0 {
		if err := w.webhook.Notify(ctx, events); err != nil {
			fmt.Fprintf(w.stderr, "ctwatch: %v\n", err)
			failed = true
		}
	}
	state.Prune(now, expiryGrace)
	if err := state.Save(); err != nil {
		fmt.Fprintf(w.stderr, "ctwatch: saving state: %v\n", err)
		failed = true
	}
	return failed
}

// scanLog reads the entries added to a log since the last run (at most
// max_entries_per_run) and passes matching certificates to consider.
func (w *watcher) scanLog(ctx context.Context, lc logConfig, state *ctwatch.State, now time.Time, consider func(ctwatch.Cert)) error {
	client := &ctwatch.LogClient{URL: lc.URL, UserAgent: userAgent()}
	sth, err := client.GetSTH(ctx)
	if err != nil {
		return err
	}
	ls, known := state.Logs[lc.URL]
	if !known {
		// Start at the current end of the log unless told otherwise: the
		// history of a busy log is far too large to read.
		ls.Next = sth.TreeSize
		if lc.StartIndex != nil {
			ls.Next = *lc.StartIndex
		}
	}
	if ls.Next > sth.TreeSize {
		return fmt.Errorf("saved position %d is beyond the tree size %d", ls.Next, sth.TreeSize)
	}
	to := min(sth.TreeSize, ls.Next+w.cfg.MaxEntriesPerRun)
	skipped := 0
	next, scanErr := client.Scan(ctx, ls.Next, to, func(index uint64, leaf *ctwatch.Leaf, err error) error {
		if err != nil {
			skipped++
			return nil
		}
		cert := ctwatch.CertFromX509(leaf.Certificate)
		cert.Precert = leaf.Precert
		cert.LoggedAt = leaf.Timestamp
		cert.Source = lc.URL
		cert.SourceID = strconv.FormatUint(index, 10)
		consider(cert)
		return nil
	})
	state.Logs[lc.URL] = ctwatch.LogState{Next: next, UpdatedAt: now}
	if skipped > 0 {
		fmt.Fprintf(w.stderr, "ctwatch: log %s: skipped %d entries that could not be parsed\n", lc.URL, skipped)
	}
	if behind := sth.TreeSize - next; scanErr == nil && behind > 0 {
		fmt.Fprintf(w.stderr, "ctwatch: log %s: %d entries left for the next run (max_entries_per_run)\n", lc.URL, behind)
	}
	return scanErr
}

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/thanhan92f1/ctwatch"
)

type onceCert struct {
	ctwatch.Cert
	DaysLeft int `json:"days_left"`
}

type onceIssuer struct {
	Issuer string `json:"issuer"`
	Count  int    `json:"count"`
}

type onceReport struct {
	Domain       string       `json:"domain"`
	Certificates []onceCert   `json:"certificates"`
	Issuers      []onceIssuer `json:"issuers"`
	Expiring     []onceCert   `json:"expiring"`
	Error        string       `json:"error,omitempty"`
}

func runOnce(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("once", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "print one JSON report per domain")
	expiringDays := fs.Int("expiring-days", 30, "list certificates expiring within this many `days`")
	includeExpired := fs.Bool("include-expired", false, "include expired certificates")
	noSubdomains := fs.Bool("no-subdomains", false, "only certificates for the exact domain names")
	crtshURL := fs.String("crtsh-url", "https://crt.sh", "crt.sh base `URL` (for mirrors)")
	timeout := fs.Duration("timeout", 5*time.Minute, "overall time limit per domain")
	minInterval := fs.Duration("min-interval", 5*time.Second, "minimum time between crt.sh requests")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: ctwatch once [flags] <domain>...")
		fmt.Fprintln(stderr, "\nReport the certificates crt.sh knows for each domain: issuers, names,")
		fmt.Fprintln(stderr, "validity and certificates expiring soon.\n\nFlags:")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return exitUsage
	}
	var domains []string
	for _, arg := range fs.Args() {
		d, err := ctwatch.NormalizeDomain(arg)
		if err != nil {
			fmt.Fprintf(stderr, "ctwatch: %v\n", err)
			return exitUsage
		}
		domains = append(domains, d)
	}

	src := &ctwatch.CrtSh{
		BaseURL:        *crtshURL,
		UserAgent:      userAgent(),
		ExcludeExpired: !*includeExpired,
		MinInterval:    *minInterval,
	}
	now := time.Now().UTC()
	code := exitOK
	for i, domain := range domains {
		dctx, cancel := context.WithTimeout(ctx, *timeout)
		certs, err := src.Search(dctx, domain, !*noSubdomains)
		cancel()
		report := buildOnceReport(domain, certs, now, *expiringDays)
		if err != nil {
			report.Error = err.Error()
			code = exitFailure
		}
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(report); err != nil {
				fmt.Fprintf(stderr, "ctwatch: %v\n", err)
				return exitFailure
			}
			continue
		}
		if i > 0 {
			fmt.Fprintln(stdout)
		}
		printOnceReport(stdout, report, *expiringDays, *includeExpired)
	}
	return code
}

func daysLeft(notAfter, now time.Time) int {
	return int(math.Floor(notAfter.Sub(now).Hours() / 24))
}

func buildOnceReport(domain string, certs []ctwatch.Cert, now time.Time, expiringDays int) onceReport {
	report := onceReport{
		Domain:       domain,
		Certificates: []onceCert{},
		Issuers:      []onceIssuer{},
		Expiring:     []onceCert{},
	}
	counts := make(map[string]int)
	for _, c := range certs {
		oc := onceCert{Cert: c, DaysLeft: daysLeft(c.NotAfter, now)}
		report.Certificates = append(report.Certificates, oc)
		counts[c.IssuerShort()]++
		if oc.DaysLeft >= 0 && oc.DaysLeft <= expiringDays {
			report.Expiring = append(report.Expiring, oc)
		}
	}
	for issuer, n := range counts {
		report.Issuers = append(report.Issuers, onceIssuer{Issuer: issuer, Count: n})
	}
	sort.Slice(report.Issuers, func(i, j int) bool {
		if report.Issuers[i].Count != report.Issuers[j].Count {
			return report.Issuers[i].Count > report.Issuers[j].Count
		}
		return report.Issuers[i].Issuer < report.Issuers[j].Issuer
	})
	sort.Slice(report.Expiring, func(i, j int) bool {
		return report.Expiring[i].NotAfter.Before(report.Expiring[j].NotAfter)
	})
	return report
}

func joinNames(names []string, limit int) string {
	if len(names) <= limit {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s (+%d more)", strings.Join(names[:limit], ", "), len(names)-limit)
}

func printOnceReport(w io.Writer, r onceReport, expiringDays int, includeExpired bool) {
	scope := "expired certificates excluded"
	if includeExpired {
		scope = "expired certificates included"
	}
	fmt.Fprintf(w, "%s: %d certificates from crt.sh (%s)\n", r.Domain, len(r.Certificates), scope)
	if r.Error != "" {
		fmt.Fprintf(w, "error: %s\n", r.Error)
		return
	}
	if len(r.Certificates) == 0 {
		return
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "\nNOT BEFORE\tNOT AFTER\tDAYS LEFT\tISSUER\tNAMES")
	for _, c := range r.Certificates {
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\n",
			c.NotBefore.Format("2006-01-02"), c.NotAfter.Format("2006-01-02"),
			c.DaysLeft, c.IssuerShort(), joinNames(c.Names(), 3))
	}
	_ = tw.Flush()

	fmt.Fprintln(w, "\nIssuers:")
	for _, is := range r.Issuers {
		fmt.Fprintf(w, "  %4d  %s\n", is.Count, is.Issuer)
	}
	fmt.Fprintf(w, "\nExpiring within %d days: %d\n", expiringDays, len(r.Expiring))
	for _, c := range r.Expiring {
		fmt.Fprintf(w, "  %s (%d days)  %s\n", c.NotAfter.Format("2006-01-02"), c.DaysLeft, joinNames(c.Names(), 3))
	}
}

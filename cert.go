package ctwatch

import (
	"crypto/x509"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Cert is a certificate (or precertificate) as reported by a source.
type Cert struct {
	// Key identifies the certificate across sources: the serial number
	// in lowercase hex without leading zeros. A precertificate and the
	// final certificate share it, so they are reported once.
	Key string `json:"key"`
	// Serial is the serial number as given by the source.
	Serial string `json:"serial"`
	// Issuer is the issuer distinguished name.
	Issuer string `json:"issuer"`
	// CommonName is the subject common name, if any.
	CommonName string `json:"common_name,omitempty"`
	// DNSNames are the DNS subject alternative names.
	DNSNames []string `json:"dns_names"`
	// NotBefore and NotAfter bound the validity period.
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	// LoggedAt is when the entry was added to the log, if known.
	LoggedAt time.Time `json:"logged_at"`
	// Precert is true for precertificate entries.
	Precert bool `json:"precert"`
	// Source is "crt.sh" or the URL of the CT log.
	Source string `json:"source"`
	// SourceID is the crt.sh certificate ID or the log entry index.
	SourceID string `json:"source_id"`
}

// Names returns the common name and DNS names, lowercased and without
// duplicates, in a stable order.
func (c Cert) Names() []string {
	seen := make(map[string]bool)
	var names []string
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" && !seen[s] {
			seen[s] = true
			names = append(names, s)
		}
	}
	add(c.CommonName)
	for _, n := range c.DNSNames {
		add(n)
	}
	sort.Strings(names)
	return names
}

// IssuerShort returns a compact issuer label such as "R11 (Let's Encrypt)"
// from the issuer distinguished name.
func (c Cert) IssuerShort() string {
	var cn, org string
	for _, part := range strings.Split(c.Issuer, ",") {
		key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		switch strings.ToUpper(strings.TrimSpace(key)) {
		case "CN":
			cn = strings.TrimSpace(value)
		case "O":
			org = strings.TrimSpace(value)
		}
	}
	switch {
	case cn != "" && org != "" && !strings.Contains(cn, org):
		return fmt.Sprintf("%s (%s)", cn, org)
	case cn != "":
		return cn
	case org != "":
		return org
	}
	return c.Issuer
}

// NormalizeSerial turns a serial number in hex (optionally with colons)
// into lowercase hex without leading zeros.
func NormalizeSerial(s string) string {
	s = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), ":", ""))
	s = strings.TrimLeft(s, "0")
	if s == "" {
		return "0"
	}
	return s
}

// CertFromX509 converts a parsed certificate.
func CertFromX509(x *x509.Certificate) Cert {
	serial := fmt.Sprintf("%x", x.SerialNumber)
	return Cert{
		Key:        NormalizeSerial(serial),
		Serial:     serial,
		Issuer:     x.Issuer.String(),
		CommonName: x.Subject.CommonName,
		DNSNames:   append([]string(nil), x.DNSNames...),
		NotBefore:  x.NotBefore.UTC(),
		NotAfter:   x.NotAfter.UTC(),
	}
}

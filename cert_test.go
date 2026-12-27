package ctwatch

import (
	"reflect"
	"testing"
	"time"
)

func TestCertNames(t *testing.T) {
	c := Cert{CommonName: "WWW.example.com", DNSNames: []string{"www.example.com", "example.com", " ", "api.example.com"}}
	want := []string{"api.example.com", "example.com", "www.example.com"}
	if got := c.Names(); !reflect.DeepEqual(got, want) {
		t.Errorf("Names() = %v, want %v", got, want)
	}
}

func TestIssuerShort(t *testing.T) {
	cases := map[string]string{
		"C=US, O=Let's Encrypt, CN=R11":            "R11 (Let's Encrypt)",
		"CN=Test Issuing CA,O=Example Test PKI":    "Test Issuing CA (Example Test PKI)",
		"C=GB, O=Example Ltd, CN=Example Ltd CA 2": "Example Ltd CA 2",
		"O=Only Org":   "Only Org",
		"no structure": "no structure",
	}
	for issuer, want := range cases {
		if got := (Cert{Issuer: issuer}).IssuerShort(); got != want {
			t.Errorf("IssuerShort(%q) = %q, want %q", issuer, got, want)
		}
	}
}

func TestNormalizeSerial(t *testing.T) {
	for in, want := range map[string]string{
		"04A3B2":   "4a3b2",
		"00:0a:ff": "aff",
		"0000":     "0",
	} {
		if got := NormalizeSerial(in); got != want {
			t.Errorf("NormalizeSerial(%q) = %q, want %q", in, got, want)
		}
	}
	if got := NormalizeSerial("  abc\t"); got != "abc" {
		t.Errorf("surrounding whitespace not trimmed: %q", got)
	}
}

func TestCertFromX509(t *testing.T) {
	ca := newTestCA(t)
	nb := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	x := ca.issue(t, 0x0a1b2c, "www.example.com", []string{"www.example.com", "example.com"}, nb, nb.Add(90*24*time.Hour))
	c := CertFromX509(x)
	if c.Key != "a1b2c" || c.Serial != "a1b2c" {
		t.Errorf("serial: key %q serial %q", c.Key, c.Serial)
	}
	if c.IssuerShort() != "Test Issuing CA (Example Test PKI)" {
		t.Errorf("issuer %q", c.Issuer)
	}
	if !c.NotBefore.Equal(nb) || c.NotAfter.Sub(c.NotBefore) != 90*24*time.Hour {
		t.Errorf("validity %v - %v", c.NotBefore, c.NotAfter)
	}
	if !reflect.DeepEqual(c.Names(), []string{"example.com", "www.example.com"}) {
		t.Errorf("names %v", c.Names())
	}
}

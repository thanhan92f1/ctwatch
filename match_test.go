package ctwatch

import (
	"testing"
)

func mustMatcher(t *testing.T, cfg MatcherConfig) *Matcher {
	t.Helper()
	m, err := NewMatcher(cfg)
	if err != nil {
		t.Fatalf("NewMatcher: %v", err)
	}
	return m
}

func TestDomainMatching(t *testing.T) {
	m := mustMatcher(t, MatcherConfig{Domains: []string{"Example.COM."}, IncludeSubdomains: true})
	cases := []struct {
		name string
		want bool
	}{
		{"example.com", true},
		{"EXAMPLE.com.", true},
		{"www.example.com", true},
		{"*.example.com", true},
		{"a.b.example.com", true},
		{"notexample.com", false},
		{"example.com.evil.net", false},
		{"example.net", false},
		{"Some Org Inc", false},
		{"admin@example.com", false},
		{"", false},
	}
	for _, c := range cases {
		match, ok := m.MatchName(c.name)
		if ok != c.want {
			t.Errorf("MatchName(%q) = %v, want %v", c.name, ok, c.want)
			continue
		}
		if ok && (match.Rule != "domain" || match.Target != "example.com" || match.Name != c.name) {
			t.Errorf("MatchName(%q) = %+v", c.name, match)
		}
	}
}

func TestSubdomainsCanBeExcluded(t *testing.T) {
	m := mustMatcher(t, MatcherConfig{Domains: []string{"example.com"}})
	if _, ok := m.MatchName("example.com"); !ok {
		t.Error("exact domain should match")
	}
	if _, ok := m.MatchName("www.example.com"); ok {
		t.Error("subdomain matched although IncludeSubdomains is false")
	}
	// A wildcard certificate covers the apex label only as *.example.com.
	if _, ok := m.MatchName("*.example.com"); !ok {
		t.Error("*.example.com should be treated as example.com")
	}
}

func TestPatterns(t *testing.T) {
	m := mustMatcher(t, MatcherConfig{Patterns: []string{"*shop*.example.net", "mail-*.example.org"}})
	for name, want := range map[string]bool{
		"shop.example.net":          true,
		"myshop-eu.example.net":     true,
		"a.shop.b.example.net":      true,
		"shop.example.net.evil.com": false,
		"store.example.net":         false,
		"mail-01.example.org":       true,
		"mail.example.org":          false,
	} {
		_, ok := m.MatchName(name)
		if ok != want {
			t.Errorf("MatchName(%q) = %v, want %v", name, ok, want)
		}
	}
}

func TestNewMatcherValidation(t *testing.T) {
	bad := []MatcherConfig{
		{},
		{Domains: []string{"exa mple.com"}},
		{Domains: []string{"b\u00fccher.example"}},
		{Domains: []string{"-bad.example"}},
		{Patterns: []string{"*"}},
		{Patterns: []string{"*.*"}},
	}
	for _, cfg := range bad {
		if _, err := NewMatcher(cfg); err == nil {
			t.Errorf("NewMatcher(%+v) succeeded, want error", cfg)
		}
	}
}

func TestLookalikes(t *testing.T) {
	m := mustMatcher(t, MatcherConfig{
		Domains:           []string{"example.com", "paypal.co.uk", "apple.com"},
		IncludeSubdomains: true,
		Lookalike:         LookalikeOptions{Enabled: true, Contains: true},
	})
	cases := []struct {
		name, rule, target string
	}{
		{"example.net", "lookalike:tld", "example.com"},
		{"www.example.co.uk", "lookalike:tld", "example.com"},
		{"examp1e.com", "lookalike:confusable", "example.com"},
		{"exarnple.com", "lookalike:confusable", "example.com"},
		{"ex-ample.org", "lookalike:confusable", "example.com"},
		{"xn--80ak6aa92e.com", "lookalike:confusable", "apple.com"}, // Cyrillic homograph
		{"exampel.com", "lookalike:typo", "example.com"},
		{"exampl.com", "lookalike:typo", "example.com"},
		{"examplle.com", "lookalike:typo", "example.com"},
		{"example.com.login.evil.net", "lookalike:embedded", "example.com"},
		{"example-com.evil.net", "lookalike:embedded", "example.com"},
		{"secure-example.net", "lookalike:contains", "example.com"},
		{"paypa1.co.uk", "lookalike:confusable", "paypal.co.uk"},
		{"paypal.com", "lookalike:tld", "paypal.co.uk"},
	}
	for _, c := range cases {
		match, ok := m.MatchName(c.name)
		if !ok {
			t.Errorf("MatchName(%q): no match, want %s", c.name, c.rule)
			continue
		}
		if match.Rule != c.rule || match.Target != c.target {
			t.Errorf("MatchName(%q) = %s/%s, want %s/%s", c.name, match.Rule, match.Target, c.rule, c.target)
		}
	}
	for _, name := range []string{"www.example.com", "unrelated.org", "sample.com", "exemplary.org"} {
		if match, ok := m.MatchName(name); ok && match.Rule != "domain" {
			t.Errorf("MatchName(%q) = %+v, want no look-alike", name, match)
		}
	}
}

func TestLookalikeThresholds(t *testing.T) {
	// Short labels: typos and "contains" would be far too noisy.
	m := mustMatcher(t, MatcherConfig{
		Domains:   []string{"abc.com"},
		Lookalike: LookalikeOptions{Enabled: true, Contains: true},
	})
	for _, name := range []string{"abd.com", "xabcx.com"} {
		if _, ok := m.MatchName(name); ok {
			t.Errorf("MatchName(%q) matched a short label", name)
		}
	}
	if match, ok := m.MatchName("a8c.com"); !ok || match.Rule != "lookalike:confusable" {
		t.Errorf("confusables apply to short labels too: %+v %v", match, ok)
	}

	// Typo rule disabled.
	m = mustMatcher(t, MatcherConfig{
		Domains:   []string{"example.com"},
		Lookalike: LookalikeOptions{Enabled: true, MaxDistance: -1},
	})
	if _, ok := m.MatchName("exampel.com"); ok {
		t.Error("typo matched although MaxDistance < 0")
	}

	// Disabled entirely.
	m = mustMatcher(t, MatcherConfig{Domains: []string{"example.com"}})
	if _, ok := m.MatchName("examp1e.com"); ok {
		t.Error("look-alike matched although detection is disabled")
	}
}

func TestMatchNamesDeduplicatesAndSorts(t *testing.T) {
	m := mustMatcher(t, MatcherConfig{Domains: []string{"example.com"}, IncludeSubdomains: true})
	got := m.MatchNames([]string{"www.example.com", "other.org", "api.example.com", "WWW.example.com"})
	if len(got) != 2 || got[0].Name != "api.example.com" || got[1].Name != "www.example.com" {
		t.Fatalf("MatchNames = %+v", got)
	}
}

func TestGlobMatch(t *testing.T) {
	cases := []struct {
		pattern, s string
		want       bool
	}{
		{"*", "", true},
		{"a*", "abc", true},
		{"*c", "abc", true},
		{"a*c", "ac", true},
		{"a*c", "abcbc", true},
		{"a*c", "abcb", false},
		{"*.example.com", "x.example.com", true},
		{"*.example.com", "example.com", false},
		{"a**b", "ab", true},
		{"abc", "abcd", false},
	}
	for _, c := range cases {
		if got := globMatch(c.pattern, c.s); got != c.want {
			t.Errorf("globMatch(%q, %q) = %v, want %v", c.pattern, c.s, got, c.want)
		}
	}
}

func TestRegistrable(t *testing.T) {
	for host, want := range map[string]string{
		"example.com":          "example.com",
		"www.example.com":      "example.com",
		"a.b.example.co.uk":    "example.co.uk",
		"shop.example.com.vn":  "example.com.vn",
		"example.com.evil.net": "evil.net",
		"localhost":            "localhost",
		"www.example.museum":   "example.museum",
	} {
		if got := registrable(host); got != want {
			t.Errorf("registrable(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestEditDistance(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"", "", 0},
		{"abc", "", 3},
		{"example", "example", 0},
		{"example", "exampel", 1},
		{"example", "eaxmple", 1},
		{"example", "examples", 1},
		{"example", "sample", 2},
		{"kitten", "sitting", 3},
		{"\u00e9t\u00e9", "ete", 2},
	}
	for _, c := range cases {
		if got := editDistance(c.a, c.b); got != c.want {
			t.Errorf("editDistance(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestSkeleton(t *testing.T) {
	for in, want := range map[string]string{
		"example":               "example",
		"EXAMP1E":               "example",
		"rnicrosoft":            "mlcrosoft",
		"vvikipedia":            "wlklpedla",
		"pay-pal":               "paypal",
		"\u0440\u0430y\u0440al": "paypal",
	} {
		if got := skeleton(in); got != want {
			t.Errorf("skeleton(%q) = %q, want %q", in, got, want)
		}
	}
}

func FuzzMatchName(f *testing.F) {
	m, err := NewMatcher(MatcherConfig{
		Domains:           []string{"example.com"},
		IncludeSubdomains: true,
		Patterns:          []string{"*shop*.example.net"},
		Lookalike:         LookalikeOptions{Enabled: true, Contains: true},
	})
	if err != nil {
		f.Fatal(err)
	}
	for _, seed := range []string{"example.com", "xn--80ak6aa92e.com", "xn--", "a.xn--zz.com", "*.*.example.com"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, name string) {
		m.MatchName(name)
	})
}

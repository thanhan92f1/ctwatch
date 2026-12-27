package ctwatch

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Match explains why a certificate name was selected.
type Match struct {
	// Name is the name from the certificate (a DNS SAN or the subject CN).
	Name string `json:"name"`
	// Rule is "domain", "pattern" or "lookalike:<kind>", where kind is one
	// of confusable, tld, typo, embedded or contains.
	Rule string `json:"rule"`
	// Target is the watched domain or pattern that matched.
	Target string `json:"target"`
}

// LookalikeOptions configures look-alike detection. Look-alikes are only
// visible when every certificate is inspected, that is, when tailing CT
// logs; a crt.sh search only returns names under the searched domain.
type LookalikeOptions struct {
	// Enabled turns look-alike detection on.
	Enabled bool `json:"enabled"`
	// MaxDistance is the largest edit distance (with adjacent swaps) between registrable
	// labels reported as a typo. Zero means the default of 1; negative
	// disables the typo rule.
	MaxDistance int `json:"max_distance"`
	// MinLength is the shortest watched label for which the typo and
	// contains rules apply (short labels produce too many false positives).
	// Zero means the default of 5.
	MinLength int `json:"min_length"`
	// Contains also reports names whose registrable label contains the
	// watched label, such as example-login.net for example.com.
	Contains bool `json:"contains"`
}

// MatcherConfig configures a Matcher.
type MatcherConfig struct {
	// Domains are watched registrable domains, such as example.com.
	Domains []string
	// IncludeSubdomains also matches every name below a watched domain.
	IncludeSubdomains bool
	// Patterns are additional glob patterns in which "*" matches any
	// sequence of characters, dots included (for example "*shop*.example.net").
	Patterns []string
	// Lookalike configures look-alike detection for Domains.
	Lookalike LookalikeOptions
}

type watched struct {
	domain   string // normalised, e.g. example.co.uk
	reg      string // registrable part
	label    string // registrable label, e.g. example
	skeleton string // confusable skeleton of label
	dashed   string // reg with dots replaced by hyphens
}

// Matcher decides whether certificate names concern the watch list.
// It is safe for concurrent use.
type Matcher struct {
	domains    []watched
	subdomains bool
	patterns   []string
	lookalike  LookalikeOptions
}

// NewMatcher validates the configuration and builds a Matcher.
func NewMatcher(cfg MatcherConfig) (*Matcher, error) {
	if len(cfg.Domains) == 0 && len(cfg.Patterns) == 0 {
		return nil, errors.New("nothing to watch: give at least one domain or pattern")
	}
	m := &Matcher{subdomains: cfg.IncludeSubdomains, lookalike: cfg.Lookalike}
	if m.lookalike.MaxDistance == 0 {
		m.lookalike.MaxDistance = 1
	}
	if m.lookalike.MinLength == 0 {
		m.lookalike.MinLength = 5
	}
	for _, d := range cfg.Domains {
		domain, err := NormalizeDomain(d)
		if err != nil {
			return nil, err
		}
		reg := registrable(domain)
		label := firstLabel(reg)
		m.domains = append(m.domains, watched{
			domain:   domain,
			reg:      reg,
			label:    label,
			skeleton: skeleton(label),
			dashed:   strings.ReplaceAll(reg, ".", "-"),
		})
	}
	for _, p := range cfg.Patterns {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" || strings.Trim(p, "*.") == "" {
			return nil, fmt.Errorf("pattern %q would match everything", p)
		}
		m.patterns = append(m.patterns, p)
	}
	return m, nil
}

// NormalizeDomain lowercases a domain name, removes one trailing dot and
// checks that it looks like a host name. Internationalised names must be
// given in A-label (xn--) form.
func NormalizeDomain(s string) (string, error) {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if d == "" {
		return "", errors.New("empty domain name")
	}
	if len(d) > 253 {
		return "", fmt.Errorf("domain %q is too long", s)
	}
	for _, label := range strings.Split(d, ".") {
		if label == "" || len(label) > 63 {
			return "", fmt.Errorf("domain %q has an empty or overlong label", s)
		}
		for _, c := range label {
			if !isLDH(c) {
				return "", fmt.Errorf("domain %q contains %q; use the A-label (xn--) form for internationalised names", s, c)
			}
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("domain %q has a label starting or ending with '-'", s)
		}
	}
	return d, nil
}

// normalizeName prepares a certificate name for matching. It returns false
// for values that are not host names (a CN can be any text).
func normalizeName(name string) (string, bool) {
	n := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	n = strings.TrimPrefix(n, "*.")
	if n == "" || !strings.Contains(n, ".") {
		return "", false
	}
	for _, c := range n {
		if !isLDH(c) && c != '.' && c != '_' {
			return "", false
		}
	}
	return n, true
}

// MatchName reports whether a single certificate name concerns the watch
// list, and why. Exact domain matches win over patterns, which win over
// look-alikes.
func (m *Matcher) MatchName(name string) (Match, bool) {
	n, ok := normalizeName(name)
	if !ok {
		return Match{}, false
	}
	for _, w := range m.domains {
		if n == w.domain || (m.subdomains && strings.HasSuffix(n, "."+w.domain)) {
			return Match{Name: name, Rule: "domain", Target: w.domain}, true
		}
	}
	for _, p := range m.patterns {
		if globMatch(p, n) {
			return Match{Name: name, Rule: "pattern", Target: p}, true
		}
	}
	if m.lookalike.Enabled {
		if kind, target, ok := m.lookalikeOf(n); ok {
			return Match{Name: name, Rule: "lookalike:" + kind, Target: target}, true
		}
	}
	return Match{}, false
}

// MatchNames matches every name and returns the matches sorted by name,
// one per distinct name.
func (m *Matcher) MatchNames(names []string) []Match {
	seen := make(map[string]bool)
	var out []Match
	for _, name := range names {
		key := strings.ToLower(name)
		if seen[key] {
			continue
		}
		seen[key] = true
		if match, ok := m.MatchName(name); ok {
			out = append(out, match)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (m *Matcher) lookalikeOf(n string) (kind, target string, ok bool) {
	reg := registrable(n)
	label := firstLabel(reg)
	if strings.HasPrefix(label, "xn--") {
		if decoded, err := punycodeDecode(label[4:]); err == nil {
			label = decoded
		}
	}
	sk := skeleton(label)
	for _, w := range m.domains {
		if reg == w.reg {
			// The watched domain itself or one of its subdomains.
			continue
		}
		switch {
		case label == w.label:
			return "tld", w.domain, true
		case sk == w.skeleton:
			return "confusable", w.domain, true
		case len(w.label) >= m.lookalike.MinLength && m.lookalike.MaxDistance > 0 &&
			editDistance(sk, w.skeleton) <= m.lookalike.MaxDistance:
			return "typo", w.domain, true
		case strings.Contains(n, w.reg+".") || strings.Contains(n, w.dashed):
			return "embedded", w.domain, true
		case m.lookalike.Contains && len(w.label) >= m.lookalike.MinLength &&
			strings.Contains(sk, w.skeleton):
			return "contains", w.domain, true
		}
	}
	return "", "", false
}

// secondLevel lists common second-level labels under two-letter country
// TLDs (co.uk, com.au, com.vn, ...). This is a deliberately small
// approximation of the Public Suffix List.
var secondLevel = map[string]bool{
	"ac": true, "co": true, "com": true, "edu": true, "go": true, "gob": true,
	"gov": true, "mil": true, "ne": true, "net": true, "or": true, "org": true,
}

// registrable returns the registrable domain ("eTLD+1") of a host name,
// using the secondLevel approximation.
func registrable(host string) string {
	labels := strings.Split(host, ".")
	if len(labels) <= 2 {
		return host
	}
	n := 2
	tld, sld := labels[len(labels)-1], labels[len(labels)-2]
	if len(tld) == 2 && secondLevel[sld] {
		n = 3
	}
	return strings.Join(labels[len(labels)-n:], ".")
}

func firstLabel(host string) string {
	if i := strings.IndexByte(host, '.'); i >= 0 {
		return host[:i]
	}
	return host
}

// globMatch matches s against a pattern in which '*' stands for any
// (possibly empty) sequence of characters.
func globMatch(pattern, s string) bool {
	p, i := 0, 0
	star, mark := -1, 0
	for i < len(s) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, i
			p++
		case p < len(pattern) && pattern[p] == s[i]:
			p++
			i++
		case star >= 0:
			p = star + 1
			mark++
			i = mark
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

// confusables maps characters to the ASCII letter they are commonly
// mistaken for. Digits and lookalike punctuation come first, then Latin
// letters with diacritics, Cyrillic and Greek homoglyphs.
var confusables = map[rune]rune{
	'0': 'o', '1': 'l', 'i': 'l', '|': 'l', '!': 'l', '3': 'e', '4': 'a',
	'5': 's', '7': 't', '8': 'b', '9': 'g', '$': 's', '@': 'a',
	'\u00e0': 'a', '\u00e1': 'a', '\u00e2': 'a', '\u00e3': 'a', '\u00e4': 'a', '\u00e5': 'a',
	'\u00e7': 'c', '\u00e8': 'e', '\u00e9': 'e', '\u00ea': 'e', '\u00eb': 'e',
	'\u00ec': 'l', '\u00ed': 'l', '\u00ee': 'l', '\u00ef': 'l', '\u0131': 'l',
	'\u00f1': 'n', '\u00f2': 'o', '\u00f3': 'o', '\u00f4': 'o', '\u00f5': 'o', '\u00f6': 'o',
	'\u00f9': 'u', '\u00fa': 'u', '\u00fb': 'u', '\u00fc': 'u', '\u00fd': 'y', '\u00ff': 'y',
	// Cyrillic
	'\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p', '\u0441': 'c', '\u0443': 'y',
	'\u0445': 'x', '\u0455': 's', '\u0456': 'l', '\u0458': 'j', '\u04bb': 'h', '\u04cf': 'l',
	'\u0501': 'd', '\u051b': 'q', '\u051d': 'w',
	// Greek
	'\u03b1': 'a', '\u03b9': 'l', '\u03bd': 'v', '\u03bf': 'o', '\u03c1': 'p', '\u03ba': 'k',
}

// skeleton reduces a label to a canonical form so that visually similar
// labels compare equal: confusable characters are mapped, "rn" becomes "m",
// "vv" becomes "w" and hyphens are dropped.
func skeleton(label string) string {
	var b strings.Builder
	for _, c := range strings.ToLower(label) {
		if r, ok := confusables[c]; ok {
			c = r
		}
		if c == '-' {
			continue
		}
		b.WriteRune(c)
	}
	s := b.String()
	s = strings.ReplaceAll(s, "rn", "m")
	s = strings.ReplaceAll(s, "vv", "w")
	return s
}

// editDistance returns the optimal string alignment distance between a and
// b, counted in runes: insertions, deletions, substitutions and swaps of
// two adjacent characters each cost one.
func editDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	d := make([][]int, len(ra)+1)
	for i := range d {
		d[i] = make([]int, len(rb)+1)
		d[i][0] = i
	}
	for j := range d[0] {
		d[0][j] = j
	}
	for i := 1; i <= len(ra); i++ {
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			d[i][j] = min(d[i-1][j]+1, d[i][j-1]+1, d[i-1][j-1]+cost)
			if i > 1 && j > 1 && ra[i-1] == rb[j-2] && ra[i-2] == rb[j-1] {
				d[i][j] = min(d[i][j], d[i-2][j-2]+1)
			}
		}
	}
	return d[len(ra)][len(rb)]
}

// isLDH reports whether c is a lowercase letter, a digit or a hyphen.
func isLDH(c rune) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
}

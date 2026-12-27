package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/thanhan92f1/ctwatch"
)

type config struct {
	Domains           []string                 `json:"domains"`
	IncludeSubdomains *bool                    `json:"include_subdomains"`
	Patterns          []string                 `json:"patterns"`
	Lookalike         ctwatch.LookalikeOptions `json:"lookalike"`
	CrtSh             crtshConfig              `json:"crtsh"`
	Logs              []logConfig              `json:"logs"`
	StateFile         string                   `json:"state_file"`
	Webhook           *webhookConfig           `json:"webhook"`
	ReportExisting    bool                     `json:"report_existing"`
	MaxEntriesPerRun  uint64                   `json:"max_entries_per_run"`
}

type crtshConfig struct {
	Enabled        *bool  `json:"enabled"`
	URL            string `json:"url"`
	ExcludeExpired *bool  `json:"exclude_expired"`
	MinInterval    string `json:"min_interval"`
}

type logConfig struct {
	URL        string  `json:"url"`
	StartIndex *uint64 `json:"start_index"`
}

type webhookConfig struct {
	URL    string `json:"url"`
	Format string `json:"format"`
}

const exampleConfig = `{
  "domains": ["example.com", "example.net"],
  "include_subdomains": true,
  "patterns": ["*shop*.example.org"],
  "lookalike": {"enabled": true, "max_distance": 1, "min_length": 5, "contains": false},
  "crtsh": {"enabled": true, "exclude_expired": true, "min_interval": "5s"},
  "logs": [
    {"url": "https://ct.example.org/logs/2026h1/"}
  ],
  "state_file": "ctwatch-state.json",
  "webhook": {"url": "env:CTWATCH_WEBHOOK_URL", "format": "auto"},
  "report_existing": false,
  "max_entries_per_run": 100000
}
`

// loadConfig reads and validates the configuration. Relative state file
// paths are resolved against the directory of the configuration file.
func loadConfig(path string) (*config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if cfg.StateFile == "" {
		cfg.StateFile = "ctwatch-state.json"
	}
	if !filepath.IsAbs(cfg.StateFile) {
		cfg.StateFile = filepath.Join(filepath.Dir(path), cfg.StateFile)
	}
	if cfg.MaxEntriesPerRun == 0 {
		cfg.MaxEntriesPerRun = 100000
	}
	if !cfg.crtshEnabled() && len(cfg.Logs) == 0 {
		return nil, errors.New("no source enabled: enable crtsh or list CT logs")
	}
	if cfg.crtshEnabled() && len(cfg.Domains) == 0 {
		return nil, errors.New("crt.sh polling needs at least one domain (patterns and look-alikes need CT logs)")
	}
	if _, err := cfg.minInterval(); err != nil {
		return nil, err
	}
	for _, l := range cfg.Logs {
		u, err := url.Parse(l.URL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return nil, fmt.Errorf("invalid log URL %q", l.URL)
		}
	}
	if cfg.Webhook != nil {
		if _, err := cfg.webhookURL(); err != nil {
			return nil, err
		}
	}
	return &cfg, nil
}

func (c *config) includeSubdomains() bool {
	return c.IncludeSubdomains == nil || *c.IncludeSubdomains
}

func (c *config) crtshEnabled() bool {
	return (c.CrtSh.Enabled == nil && len(c.Domains) > 0) || (c.CrtSh.Enabled != nil && *c.CrtSh.Enabled)
}

func (c *config) excludeExpired() bool {
	return c.CrtSh.ExcludeExpired == nil || *c.CrtSh.ExcludeExpired
}

func (c *config) minInterval() (time.Duration, error) {
	if c.CrtSh.MinInterval == "" {
		return 5 * time.Second, nil
	}
	d, err := time.ParseDuration(c.CrtSh.MinInterval)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("crtsh.min_interval %q must be a positive duration such as \"5s\"", c.CrtSh.MinInterval)
	}
	return d, nil
}

// webhookURL resolves "env:NAME" so that the secret URL can stay out of
// the configuration file.
func (c *config) webhookURL() (string, error) {
	raw := c.Webhook.URL
	if name, ok := strings.CutPrefix(raw, "env:"); ok {
		raw = os.Getenv(name)
		if raw == "" {
			return "", fmt.Errorf("webhook URL environment variable %s is empty", name)
		}
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", errors.New("the webhook URL must be an http(s) URL")
	}
	return raw, nil
}

func (c *config) matcher() (*ctwatch.Matcher, error) {
	return ctwatch.NewMatcher(ctwatch.MatcherConfig{
		Domains:           c.Domains,
		IncludeSubdomains: c.includeSubdomains(),
		Patterns:          c.Patterns,
		Lookalike:         c.Lookalike,
	})
}

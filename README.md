# ctwatch

Get told when a TLS certificate is issued for your domains, or for names
that look like them, using Certificate Transparency (CT). One static
binary, a JSON config file and a small state file: no database, no vendor
account.

```text
$ ctwatch watch -config ctwatch.json
New certificate for shop.example.com, issuer R11 (Let's Encrypt), valid 2026-12-27 to 2027-03-27, crt.sh 1234567890
Look-alike certificate for examp1e.com, www.examp1e.com, issuer WE1 (Google Trust Services), valid 2026-12-27 to 2027-03-27, https://ct.example.org/logs/2026h2/ 987654321
```

## Why

Every publicly trusted certificate is logged in CT. Watching the logs
catches mis-issuance, forgotten subdomains and phishing look-alikes early.
The common options are a full log monitor such as Cert Spotter (great, but
it reads every log continuously), hosted monitoring that needs an account
(Cloudflare, Facebook, Report URI, ...), or ad-hoc scripts around crt.sh
that break whenever crt.sh is overloaded. `ctwatch` sits in between:

1. Poll crt.sh for your domains and report only certificates not seen
   before, with pacing and exponential backoff because crt.sh is a free
   service that often answers 502/503 under load.
2. Or tail RFC 6962 CT logs directly and match every new entry against your
   domains and look-alike rules (TLD swaps, confusable characters and IDN
   homographs, typos, embedded names).
3. Print text or JSON lines, or post to a Slack/Discord-compatible webhook.
4. `ctwatch once example.com` gives an ad-hoc inventory: issuers, names,
   validity, certificates expiring soon.

## Install

Download a binary for Linux (amd64, arm64), macOS (amd64, arm64) or Windows
(amd64) from the [releases page](https://github.com/thanhan92f1/ctwatch/releases)
and check it against `SHA256SUMS`, or build with Go 1.22 or newer:

```sh
go install github.com/thanhan92f1/ctwatch/cmd/ctwatch@latest
```

There are no third-party dependencies.

## Ad-hoc report

```text
$ ctwatch once example.com
example.com: 3 certificates from crt.sh (expired certificates excluded)

NOT BEFORE  NOT AFTER   DAYS LEFT  ISSUER               NAMES
2026-12-20  2027-03-20  82         R11 (Let's Encrypt)  api.example.com
2026-11-02  2027-01-31  34         R10 (Let's Encrypt)  example.com, www.example.com
2026-10-15  2027-01-13  16         E6 (Let's Encrypt)   mail.example.com

Issuers:
     1  E6 (Let's Encrypt)
     1  R10 (Let's Encrypt)
     1  R11 (Let's Encrypt)

Expiring within 30 days: 1
  2027-01-13 (16 days)  mail.example.com
```

Flags: `-json`, `-expiring-days N` (default 30), `-include-expired`,
`-no-subdomains`, `-timeout`, `-min-interval`, `-crtsh-url` (for a mirror).
Exit status 1 if a query failed.

## Watching

Create a configuration (`ctwatch example-config > ctwatch.json`):

```json
{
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
```

Then run it from cron or a systemd timer, or let it loop:

```sh
ctwatch watch -config ctwatch.json            # one pass
ctwatch watch -config ctwatch.json -loop 1h   # forever, every hour
ctwatch watch -config ctwatch.json -json      # JSON lines on stdout
ctwatch watch -config ctwatch.json -dry-run   # do not save state or call the webhook
```

| Key | Meaning |
| --- | ------- |
| `domains` | Domains to watch. Required for crt.sh polling. |
| `include_subdomains` | Also match every name below a domain (default true). |
| `patterns` | Extra glob patterns, `*` matches anything including dots. Only CT log tailing sees names outside your domains. |
| `lookalike` | Look-alike detection for `domains`; needs `logs` (see below). |
| `crtsh` | `enabled` (default: on when `domains` is set), `exclude_expired` (default true), `min_interval` between requests (default 5s), `url` for a mirror. |
| `logs` | RFC 6962 log URLs (the prefix before `ct/v1/`). New logs start at their current end unless `start_index` is given. |
| `state_file` | Where seen certificates and log positions are kept, relative to the config file. |
| `webhook` | `url` (or `env:NAME` to read it from the environment) and `format`: `auto`, `slack`, `discord` or `generic`. |
| `report_existing` | Report everything on the first run instead of recording a silent baseline. |
| `max_entries_per_run` | Upper bound of log entries read per log and pass; the rest is read next time. |

The first run records a baseline of the certificates that already exist
and reports nothing, so that you are not flooded; set `report_existing` to
change that. A precertificate and its final certificate share a serial
number and are reported once.

### Look-alike rules

For each watched domain the registrable label (`example` in
`www.example.co.uk`) is compared with the registrable label of every name
seen in a log:

| Rule | Example for `example.com` |
| ---- | ------------------------- |
| `lookalike:tld` | `example.net`, `example.co.uk` |
| `lookalike:confusable` | `examp1e.com`, `exarnple.com`, `ex-ample.org`, IDN homographs such as `xn--...` with Cyrillic letters |
| `lookalike:typo` | `exampel.com`, `exampl.com` (edit distance with adjacent swaps, labels of 5+ characters) |
| `lookalike:embedded` | `example.com.login.evil.net`, `example-com.evil.net` |
| `lookalike:contains` | `secure-example.net` (opt-in with `"contains": true`) |

crt.sh can only be searched by domain, so look-alikes are found only when
tailing logs.

### Webhooks

`format: "auto"` sends `{"text": ...}` to `hooks.slack.com`,
`{"content": ...}` (split into 2000-character messages) to Discord, and
`{"text": ..., "content": ..., "events": [...]}` to anything else, which
works with Slack- and Discord-compatible receivers (Mattermost, Rocket.Chat,
self-hosted bridges) and gives scripts the full data. 429 and 5xx answers
are retried with backoff. Keep the webhook URL out of the config file with
`"url": "env:CTWATCH_WEBHOOK_URL"`.

## About crt.sh

crt.sh is a free community service run by Sectigo. Its JSON output is not a
documented API, it has no SLA, and it is regularly overloaded: expect HTTP
502/503/504 answers and timeouts for large domains, and limits on
clients that send many queries (the public PostgreSQL interface, for
example, allows five concurrent connections per IP address).
ctwatch therefore:

1. Sends at most one request per `min_interval` (default 5 s), two per
   domain (`example.com` and `%.example.com`).
2. Retries 429, 5xx, network errors and truncated responses up to five
   times with exponential backoff (5 s, 10 s, 20 s, ... capped at 2 min)
   plus jitter, and honours `Retry-After`.
3. Excludes expired certificates by default to keep answers small.

Polling every few hours is plenty; CT logs have a maximum merge delay of
24 hours anyway.

## Library

The package `github.com/thanhan92f1/ctwatch` exposes the pieces:
`Matcher`, `CrtSh` (behind the `Searcher` interface), `LogClient` and
`ParseLeaf`, `State` and `Webhook`. See the
[package documentation](https://pkg.go.dev/github.com/thanhan92f1/ctwatch).

## Limitations

1. Only RFC 6962 logs are supported. Logs that only offer the newer static
   CT API (tiled logs) cannot be tailed yet; use crt.sh polling for them.
2. Signed tree heads and inclusion proofs are not verified: ctwatch trusts
   the log's HTTPS endpoint. It notices new certificates; it does not audit
   logs.
3. Tailing a large log in real time needs a lot of requests. ctwatch reads
   sequentially and caps each pass with `max_entries_per_run`; pick smaller
   or regional logs, or rely on crt.sh polling for your own domains.
4. Registrable domains are approximated (common second-level labels under
   two-letter country TLDs) instead of using the full Public Suffix List.
5. Look-alike rules are heuristics; expect some false positives with
   `contains` and short labels, and novel tricks they do not cover.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: see
[SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE).

# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-27

### Added

- `Matcher` for domains, subdomains, glob patterns and look-alikes (TLD
  swap, confusable characters and IDN homographs via a built-in punycode
  decoder, typos by edit distance, embedded domains, optional "contains").
- `CrtSh` search client with request pacing, retries with exponential
  backoff and jitter, and `Retry-After` support.
- `LogClient` for RFC 6962 `get-sth` / `get-entries` and `ParseLeaf` for
  certificate and precertificate entries.
- `State` file with atomic writes, and `Webhook` notifications in Slack,
  Discord or generic JSON format.
- `ctwatch once` ad-hoc report (issuers, names, validity, expiring soon) in
  text or JSON.
- `ctwatch watch` with a JSON configuration: crt.sh polling and/or CT log
  tailing, baseline on the first run, text or JSON lines output, webhook
  notifications, `-loop` and `-dry-run`; `ctwatch example-config`.
- CI: vet and race-enabled tests on Linux/macOS/Windows with Go 1.22, 1.23
  and stable, golangci-lint, gofmt, fuzzing, gitleaks.
- Release workflow publishing binaries for Linux (amd64, arm64), macOS
  (amd64, arm64) and Windows (amd64) with `SHA256SUMS`.

[Unreleased]: https://github.com/thanhan92f1/ctwatch/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/thanhan92f1/ctwatch/releases/tag/v0.1.0

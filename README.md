# ctwatch

Get told when a TLS certificate is issued for your domains, or for names
that look like them, using Certificate Transparency (CT). One static
binary, a JSON config file and a small state file: no database, no vendor
account.

## Why

Every publicly trusted certificate is logged in CT. Watching those logs
catches mis-issuance, forgotten subdomains and phishing look-alikes early,
but the usual options are heavy (running a full log monitor), hosted
(an account with a monitoring vendor) or fragile scripts around crt.sh.
`ctwatch` sits in between:

1. Poll crt.sh for your domains and report only certificates not seen
   before.
2. Or tail RFC 6962 CT logs directly and match every new entry against your
   domains and look-alike rules (typos, confusable characters, TLD swaps).
3. Print text or JSON lines, or post to a Slack/Discord-compatible webhook.

## Status

Work in progress; see `CHANGELOG.md`.

## License

MIT, see [LICENSE](LICENSE).

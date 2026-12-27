# Security policy

## Supported versions

Only the latest released version receives security fixes.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub:
**Security > Report a vulnerability** on
<https://github.com/thanhan92f1/ctwatch/security/advisories/new>.

Please do not open a public issue for security problems. You should get a
first answer within a week. Once a fix is released, the advisory is
published with credit to the reporter unless you prefer otherwise.

Relevant areas include crashes or unbounded memory use caused by hostile
responses from a CT log or search service, state file corruption, and
problems in the release artifacts. ctwatch does not verify signed tree
heads, so a malicious log hiding certificates is a known limitation, not a
vulnerability.

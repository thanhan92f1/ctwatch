// Package ctwatch watches Certificate Transparency for certificates issued
// to your domains and to look-alike names.
//
// The building blocks are small and independent:
//
//   - [Matcher] decides whether certificate names concern the watch list:
//     exact domains and their subdomains, glob patterns, and look-alikes
//     (TLD swaps, confusable characters including IDN homographs, typos,
//     embedded domain names).
//   - [CrtSh] searches the crt.sh database (a [Searcher]) with pacing,
//     retries and exponential backoff.
//   - [LogClient] reads RFC 6962 logs and [ParseLeaf] decodes their entries,
//     including precertificates, with crypto/x509.
//   - [State] remembers reported certificates and log positions in a JSON
//     file, so that only new certificates are reported.
//   - [Webhook] posts [Event] values to Slack, Discord or any receiver that
//     accepts their JSON.
//
// The ctwatch command in cmd/ctwatch combines them.
package ctwatch

# Contributing

Thanks for helping! Bug reports about certificates that were missed or
reported twice are especially welcome; please include the crt.sh ID or the
log URL and entry index.

## Development

```sh
gofmt -l .
go vet ./...
go test -race ./...
golangci-lint run
```

Tests never touch the network: crt.sh and CT logs are emulated with
`net/http/httptest`, and test certificates are generated on the fly with
`crypto/x509`. Please keep it that way and add a test for every behaviour
change. There are no third-party dependencies; adding one needs a good
reason.

## Pull requests

1. Keep changes focused; one topic per pull request.
2. Add an entry under `## [Unreleased]` in `CHANGELOG.md`.
3. CI (vet, tests with `-race` on Linux/macOS/Windows with Go 1.22, 1.23
   and stable, golangci-lint, gitleaks) must pass before merging.

By contributing you agree that your work is licensed under the MIT license.

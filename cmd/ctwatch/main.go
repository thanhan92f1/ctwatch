// Command ctwatch reports certificates issued for your domains, and for
// look-alike names, using Certificate Transparency.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
)

// Exit statuses.
const (
	exitOK      = 0
	exitFailure = 1
	exitUsage   = 2
)

const usage = `ctwatch watches Certificate Transparency for certificates issued to your
domains and to look-alike names.

Usage:
  ctwatch once [flags] <domain>...      ad-hoc report from crt.sh
  ctwatch watch -config <file> [flags]  report new certificates (crt.sh and/or CT logs)
  ctwatch example-config                print an example configuration file
  ctwatch version                       print the version

Run "ctwatch <command> -h" for the flags of a command.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	switch args[0] {
	case "once":
		return runOnce(ctx, args[1:], stdout, stderr)
	case "watch":
		return runWatch(ctx, args[1:], stdout, stderr)
	case "example-config":
		fmt.Fprint(stdout, exampleConfig)
		return exitOK
	case "version", "-version", "--version":
		fmt.Fprintf(stdout, "ctwatch %s\n", version())
		return exitOK
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, usage)
		return exitOK
	default:
		fmt.Fprintf(stderr, "ctwatch: unknown command %q\n\n%s", args[0], usage)
		return exitUsage
	}
}

// buildVersion is set at release time with -ldflags "-X main.buildVersion=...".
var buildVersion = ""

func version() string {
	if buildVersion != "" {
		return buildVersion
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		return info.Main.Version
	}
	return "(devel)"
}

func userAgent() string {
	return "ctwatch/" + version() + " (+https://github.com/thanhan92f1/ctwatch)"
}

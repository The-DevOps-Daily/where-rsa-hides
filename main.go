package main

import (
	"flag"
	"fmt"
	"os"
	"time"
)

var version = "0.1.1"

const usage = `where-rsa-hides: find RSA and missing post-quantum key exchange in a stack.

Usage:
  where-rsa-hides <command> [flags] <targets...>

Commands:
  ssh   host[:port] ...        server host keys, signature and key-exchange algorithms
  keys  [dir-or-file ...]      local SSH keys and authorized_keys (default ~/.ssh)
  tls   host[:port] ...        certificate chain key types, TLS version, hybrid PQ key exchange
  dkim  domain ...             DKIM selectors (common list, or --selectors)
  jwks  url ...                JWKS or OpenID configuration URLs (kty, alg, key size)
  jwt   file|- ...             JWT/JWE samples, one per line or whitespace separated (header only)

Flags (after the command):
  --json             JSON output instead of a table
  --ci               exit 1 when a finding is at or above --fail-on, 3 when a check errored
  --fail-on LEVEL    info, low, medium (default) or high
  --timeout DUR      per-connection timeout (default 10s)
  --starttls smtp    (tls) upgrade an SMTP connection with STARTTLS first
  --selectors a,b    (dkim) selectors to check instead of the built-in list
  --dns host:port    (dkim) use this DNS server instead of the system resolver

JWTs are read from files or stdin, never from the command line, so they do not
end up in shell history or ps output.
`

type opts struct {
	json      bool
	ci        bool
	failOn    string
	timeout   time.Duration
	starttls  string
	selectors string
	dns       string
}

func main() {
	if len(os.Args) < 2 || os.Args[1] == "-h" || os.Args[1] == "--help" || os.Args[1] == "help" {
		fmt.Print(usage)
		os.Exit(2)
	}
	if os.Args[1] == "version" || os.Args[1] == "--version" {
		fmt.Println(version)
		return
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	var o opts
	fs.BoolVar(&o.json, "json", false, "")
	fs.BoolVar(&o.ci, "ci", false, "")
	fs.StringVar(&o.failOn, "fail-on", "medium", "")
	fs.DurationVar(&o.timeout, "timeout", 10*time.Second, "")
	fs.StringVar(&o.starttls, "starttls", "", "")
	fs.StringVar(&o.selectors, "selectors", "", "")
	fs.StringVar(&o.dns, "dns", "", "")
	fs.Parse(os.Args[2:])
	if _, ok := severityRank[o.failOn]; !ok || o.failOn == "error" || o.failOn == "ok" {
		fmt.Fprintln(os.Stderr, "--fail-on must be info, low, medium or high")
		os.Exit(2)
	}
	targets := fs.Args()

	var results []Result
	switch cmd {
	case "ssh":
		need(targets)
		for _, t := range targets {
			results = append(results, scanSSH(t, o.timeout)...)
		}
	case "keys":
		if len(targets) == 0 {
			home, _ := os.UserHomeDir()
			targets = []string{home + "/.ssh"}
		}
		results = scanKeys(targets)
	case "tls":
		need(targets)
		for _, t := range targets {
			results = append(results, scanTLS(t, o.starttls, o.timeout)...)
		}
	case "dkim":
		need(targets)
		for _, t := range targets {
			results = append(results, scanDKIM(t, o.selectors, o.dns, o.timeout)...)
		}
	case "jwks":
		need(targets)
		for _, t := range targets {
			results = append(results, scanJWKS(t, o.timeout)...)
		}
	case "jwt":
		need(targets)
		results = scanJWTInputs(targets)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}

	rep := newReport(results)
	if o.json {
		writeJSON(os.Stdout, rep)
	} else {
		writeTable(os.Stdout, rep)
	}
	if o.ci {
		os.Exit(exitCode(results, o.failOn))
	}
}

func need(t []string) {
	if len(t) == 0 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}

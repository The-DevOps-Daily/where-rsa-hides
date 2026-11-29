package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"text/tabwriter"
	"unicode"
	"unicode/utf8"
)

const maxField = 200

// clean makes a remote-controlled string safe for a terminal: control
// characters (C0, DEL, C1), invalid UTF-8 and other non-printable runes such
// as bidi overrides become visible escapes, and long values are cut.
func clean(s string) string {
	var b strings.Builder
	n := 0
	for i := 0; i < len(s); {
		if n >= maxField {
			b.WriteString("...")
			break
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, "\\x%02x", s[i])
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			fmt.Fprintf(&b, "\\x%02x", r)
		case r != ' ' && !unicode.IsPrint(r):
			fmt.Fprintf(&b, "\\u%04x", r)
		default:
			b.WriteRune(r)
		}
		i += size
		n++
	}
	return b.String()
}

// Severity order: ok < info < low < medium < high. "error" means the check
// could not run, which is never the same as a clean result.
var severityRank = map[string]int{"ok": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "error": 5}

type Result struct {
	Check     string `json:"check"`
	Target    string `json:"target"`
	Item      string `json:"item"`
	Algorithm string `json:"algorithm"`
	Bits      int    `json:"bits,omitempty"`
	Severity  string `json:"severity"`
	Note      string `json:"note"`
}

type Report struct {
	Tool    string         `json:"tool"`
	Version string         `json:"version"`
	Results []Result       `json:"results"`
	Summary map[string]int `json:"summary"`
}

func newReport(results []Result) Report {
	s := map[string]int{}
	for _, r := range results {
		s[r.Severity]++
	}
	return Report{Tool: "where-rsa-hides", Version: version, Results: results, Summary: s}
}

func writeJSON(w io.Writer, rep Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

func writeTable(w io.Writer, rep Report) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "CHECK\tTARGET\tITEM\tALGORITHM\tBITS\tSEVERITY\tNOTE")
	for _, r := range rep.Results {
		bits := ""
		if r.Bits > 0 {
			bits = fmt.Sprint(r.Bits)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", clean(r.Check), clean(r.Target), clean(r.Item), clean(r.Algorithm), bits, strings.ToUpper(r.Severity), clean(r.Note))
	}
	tw.Flush()
	keys := make([]string, 0, len(rep.Summary))
	for k := range rep.Summary {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return severityRank[keys[i]] > severityRank[keys[j]] })
	parts := []string{}
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, rep.Summary[k]))
	}
	fmt.Fprintf(w, "\n%d rows: %s\n", len(rep.Results), strings.Join(parts, " "))
}

// exitCode: 1 when any finding is at or above failOn, else 3 when any check
// errored, else 0. Only used in --ci mode.
func exitCode(results []Result, failOn string) int {
	threshold := severityRank[failOn]
	errored := false
	for _, r := range results {
		if r.Severity == "error" {
			errored = true
			continue
		}
		if severityRank[r.Severity] >= threshold {
			return 1
		}
	}
	if errored {
		return 3
	}
	return 0
}

// errText drops the local and remote addresses that net errors carry, so a
// shared report does not leak the scanning machine's IP.
func errText(err error) string {
	var op *net.OpError
	if errors.As(err, &op) && op.Err != nil {
		return op.Op + ": " + op.Err.Error()
	}
	return err.Error()
}

func rsaSeverity(bits int) string {
	if bits < 2048 {
		return "high"
	}
	return "low"
}

func rsaNote(bits int, what string) string {
	if bits < 2048 {
		return fmt.Sprintf("RSA-%d %s: below the 2048-bit floor, replace now", bits, what)
	}
	return fmt.Sprintf("RSA %s: fine today, on NIST IR 8547's deprecate-2030 / disallow-2035 list", what)
}

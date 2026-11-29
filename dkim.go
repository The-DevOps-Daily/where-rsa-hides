package main

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// Selectors that common providers and defaults use. Random per-domain
// selectors (Amazon SES Easy DKIM, for example) cannot be guessed: pass them
// with --selectors.
var commonSelectors = []string{
	"default", "dkim", "mail", "email", "smtp", "selector", "selector1", "selector2",
	"google", "k1", "k2", "k3", "s1", "s2", "s3", "mx", "key1", "key2", "sig1",
	"fm1", "fm2", "fm3", "protonmail", "protonmail2", "protonmail3", "resend",
	"mandrill", "mailjet", "zendesk1", "zendesk2", "cm", "pm", "mg", "mta", "everlytickey1",
	"everlytickey2", "dk", "ed25519", "ed", "rsa", "2024", "2025", "2026",
}

var errNotDKIM = errors.New("not a DKIM key record")

type dkimKey struct {
	KeyType string
	Bits    int
	Revoked bool
}

func parseDKIM(rec string) (dkimKey, error) {
	tags := map[string]string{}
	for _, part := range strings.Split(rec, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		tags[strings.ToLower(strings.TrimSpace(k))] = strings.Join(strings.Fields(v), "")
	}
	p, ok := tags["p"]
	if !ok {
		return dkimKey{}, errNotDKIM
	}
	kt := strings.ToLower(tags["k"])
	if kt == "" {
		kt = "rsa" // RFC 6376 default
	}
	if p == "" {
		return dkimKey{KeyType: kt, Revoked: true}, nil
	}
	raw, err := base64.StdEncoding.DecodeString(p)
	if err != nil {
		return dkimKey{}, fmt.Errorf("p= is not base64: %w", err)
	}
	switch kt {
	case "ed25519":
		if len(raw) != 32 {
			return dkimKey{}, fmt.Errorf("ed25519 key is %d bytes, want 32", len(raw))
		}
		return dkimKey{KeyType: "ed25519", Bits: 256}, nil
	case "rsa":
		if pub, err := x509.ParsePKIXPublicKey(raw); err == nil {
			if rk, ok := pub.(*rsa.PublicKey); ok {
				return dkimKey{KeyType: "rsa", Bits: rk.N.BitLen()}, nil
			}
			return dkimKey{}, errors.New("k=rsa but key is not RSA")
		}
		if rk, err := x509.ParsePKCS1PublicKey(raw); err == nil {
			return dkimKey{KeyType: "rsa", Bits: rk.N.BitLen()}, nil
		}
		return dkimKey{}, errors.New("cannot parse RSA key")
	}
	return dkimKey{KeyType: kt}, nil
}

func scanDKIM(domain, selectors, dnsServer string, timeout time.Duration) []Result {
	sels := commonSelectors
	if selectors != "" {
		sels = strings.Split(selectors, ",")
	}
	res := net.DefaultResolver
	if dnsServer != "" {
		res = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: timeout}
			return d.DialContext(ctx, network, dnsServer)
		}}
	}
	var out []Result
	found, revoked, ed := 0, 0, false
	for _, s := range sels {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		name := s + "._domainkey." + domain
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		txts, err := res.LookupTXT(ctx, name)
		cancel()
		if err != nil {
			var de *net.DNSError
			if errors.As(err, &de) && de.IsNotFound {
				continue
			}
			out = append(out, Result{Check: "dkim", Target: domain, Item: "selector " + s, Severity: "error", Note: errText(err)})
			continue
		}
		for _, t := range txts {
			k, err := parseDKIM(t)
			if errors.Is(err, errNotDKIM) {
				continue
			}
			if err != nil {
				out = append(out, Result{Check: "dkim", Target: domain, Item: "selector " + s, Severity: "error", Note: "malformed DKIM record: " + err.Error()})
				continue
			}
			if k.Revoked {
				revoked++
			} else {
				found++
			}
			r := Result{Check: "dkim", Target: domain, Item: "selector " + s, Algorithm: k.KeyType, Bits: k.Bits}
			switch {
			case k.Revoked:
				r.Severity, r.Note = "info", "revoked (empty p=)"
			case k.KeyType == "ed25519":
				ed = true
				r.Severity, r.Note = "info", "Ed25519 (RFC 8463); keep an RSA selector too, many receivers only verify RSA"
			case k.KeyType == "rsa" && k.Bits < 1024:
				r.Severity, r.Note = "high", "RSA below 1024 bits: receivers may ignore it"
			case k.KeyType == "rsa" && k.Bits < 2048:
				r.Severity, r.Note = "medium", "RSA-1024: below NIST's 112-bit floor, rotate to 2048"
			case k.KeyType == "rsa":
				r.Severity, r.Note = "low", "RSA-2048+: fine today, on NIST IR 8547's 2030/2035 list"
			default:
				r.Severity, r.Note = "info", "unknown k="
			}
			out = append(out, r)
		}
	}
	sum := Result{Check: "dkim", Target: domain, Item: "summary", Algorithm: fmt.Sprintf("%d keys", found), Severity: "info",
		Note: fmt.Sprintf("checked %d selectors; %d revoked; Ed25519 selector found: %v", len(sels), revoked, ed)}
	if found == 0 {
		sum.Note += "; none found (random selectors such as SES Easy DKIM need --selectors)"
	}
	return append(out, sum)
}

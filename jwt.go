package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

var mldsaAlgs = map[string]bool{"ML-DSA-44": true, "ML-DSA-65": true, "ML-DSA-87": true}

type joseHeader struct {
	Alg string `json:"alg"`
	Enc string `json:"enc"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

// classifyJWT reads only the protected header. The payload and signature are
// never decoded or printed.
func classifyJWT(target string, n int, tok string) Result {
	r := Result{Check: "jwt", Target: target, Item: fmt.Sprintf("token %d", n)}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 && len(parts) != 5 {
		r.Severity, r.Note = "error", fmt.Sprintf("not a JWS/JWE (%d parts)", len(parts))
		return r
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[0], "="))
	var h joseHeader
	if err == nil {
		err = json.Unmarshal(raw, &h)
	}
	if err != nil {
		r.Severity, r.Note = "error", "header is not base64url JSON"
		return r
	}
	if h.Kid != "" {
		r.Item += " kid " + h.Kid
	}
	r.Algorithm = h.Alg
	if len(parts) == 5 {
		r.Item += " (JWE)"
		r.Algorithm = h.Alg + "/" + h.Enc
		switch {
		case h.Alg == "" || h.Enc == "":
			r.Severity, r.Note = "error", "JWE header without alg or enc"
		case strings.HasPrefix(h.Alg, "RSA"):
			r.Severity, r.Note = "medium", "RSA key transport: tokens recorded now can be opened later"
		case strings.HasPrefix(h.Alg, "ECDH"):
			r.Severity, r.Note = "medium", "ECDH key agreement: classical, harvest-now-decrypt-later applies"
		case h.Alg == "dir" || strings.HasPrefix(h.Alg, "A") && strings.Contains(h.Alg, "KW") || strings.HasPrefix(h.Alg, "PBES2"):
			r.Severity, r.Note = "info", "symmetric key management: not affected by Shor"
		default:
			r.Severity, r.Note = "info", "unrecognised JWE alg"
		}
		return r
	}
	a := strings.ToUpper(h.Alg)
	switch {
	case a == "NONE" || a == "":
		r.Severity, r.Note = "high", "unsigned token: verifiers must reject alg none"
	case strings.HasPrefix(a, "HS"):
		r.Severity, r.Note = "info", "HMAC: not broken by Shor; use a 256-bit random secret"
	case strings.HasPrefix(a, "RS") || strings.HasPrefix(a, "PS"):
		r.Severity, r.Note = "low", "RSA signature: fine today, on NIST IR 8547's 2030/2035 list"
	case strings.HasPrefix(a, "ES") || a == "EDDSA" || a == "ED25519" || a == "ED448":
		r.Severity, r.Note = "info", "elliptic curve signature: not post-quantum either"
	case mldsaAlgs[h.Alg]:
		r.Severity, r.Note = "ok", "ML-DSA (FIPS 204): post-quantum signature"
	default:
		r.Severity, r.Note = "info", "unrecognised alg"
	}
	return r
}

func scanJWTInputs(paths []string) []Result {
	var out []Result
	for _, p := range paths {
		var rd io.Reader
		name := p
		if p == "-" {
			rd, name = os.Stdin, "stdin"
		} else {
			f, err := os.Open(p)
			if err != nil {
				out = append(out, Result{Check: "jwt", Target: p, Item: "read", Severity: "error", Note: err.Error()})
				continue
			}
			defer f.Close()
			rd = f
		}
		sc := bufio.NewScanner(rd)
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		sc.Split(bufio.ScanWords)
		n := 0
		for sc.Scan() {
			tok := strings.TrimPrefix(sc.Text(), "Bearer")
			if tok == "" || !strings.Contains(tok, ".") {
				continue
			}
			n++
			out = append(out, classifyJWT(name, n, tok))
		}
		if err := sc.Err(); err != nil {
			out = append(out, Result{Check: "jwt", Target: name, Item: "read", Severity: "error", Note: err.Error()})
		}
		if n == 0 {
			out = append(out, Result{Check: "jwt", Target: name, Item: "read", Severity: "error", Note: "no tokens found"})
		}
	}
	return out
}

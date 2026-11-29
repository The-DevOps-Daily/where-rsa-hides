package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"time"
)

type jwk struct {
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	Use string `json:"use"`
}

type jwksDoc struct {
	Keys    []jwk  `json:"keys"`
	JWKSURI string `json:"jwks_uri"`
}

func fetchJSON(url string, timeout time.Duration, v any) error {
	c := &http.Client{Timeout: timeout}
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "where-rsa-hides/"+version)
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}

func classifyJWK(target string, k jwk) Result {
	item := "key"
	if k.Kid != "" {
		item = "kid " + k.Kid
	}
	if k.Use != "" {
		item += " use=" + k.Use
	}
	alg := k.Kty
	if k.Alg != "" {
		alg += "/" + k.Alg
	}
	if k.Crv != "" {
		alg += "/" + k.Crv
	}
	r := Result{Check: "jwks", Target: target, Item: item, Algorithm: alg}
	switch strings.ToUpper(k.Kty) {
	case "RSA":
		if n, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(k.N, "=")); err == nil {
			r.Bits = new(big.Int).SetBytes(n).BitLen()
		}
		r.Severity = rsaSeverity(r.Bits)
		r.Note = rsaNote(r.Bits, "signing key")
		if k.Use == "enc" || strings.HasPrefix(k.Alg, "RSA-OAEP") || k.Alg == "RSA1_5" {
			if r.Severity != "high" {
				r.Severity = "medium"
			}
			r.Note += "; RSA key transport for JWE: encrypted tokens can be recorded now and opened later"
		}
	case "EC", "OKP":
		r.Severity, r.Note = "info", "elliptic curve: not post-quantum either"
		if k.Use == "enc" || strings.HasPrefix(k.Alg, "ECDH") {
			r.Severity, r.Note = "medium", "ECDH key agreement for JWE: classical, harvest-now-decrypt-later applies"
		}
	case "AKP":
		if mldsaAlgs[k.Alg] {
			r.Severity, r.Note = "ok", "ML-DSA (FIPS 204, RFC 9964): post-quantum signature key"
		} else {
			r.Severity, r.Note = "info", "AKP key with an unrecognised alg"
		}
	case "OCT":
		r.Severity, r.Note = "info", "symmetric key published in a JWKS: check that this is intended"
	default:
		r.Severity = "info"
	}
	return r
}

func scanJWKS(url string, timeout time.Duration) []Result {
	var doc jwksDoc
	if err := fetchJSON(url, timeout, &doc); err != nil {
		return []Result{{Check: "jwks", Target: url, Item: "fetch", Severity: "error", Note: errText(err)}}
	}
	if len(doc.Keys) == 0 && doc.JWKSURI != "" {
		uri := doc.JWKSURI
		doc = jwksDoc{}
		if err := fetchJSON(uri, timeout, &doc); err != nil {
			return []Result{{Check: "jwks", Target: url, Item: "fetch jwks_uri", Severity: "error", Note: errText(err)}}
		}
	}
	if len(doc.Keys) == 0 {
		return []Result{{Check: "jwks", Target: url, Item: "keys", Severity: "error", Note: "no keys and no jwks_uri in the document"}}
	}
	var out []Result
	for _, k := range doc.Keys {
		out = append(out, classifyJWK(url, k))
	}
	return out
}

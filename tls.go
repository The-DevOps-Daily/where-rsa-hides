package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"strings"
	"time"
)

var pqGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

func isPQGroup(c tls.CurveID) bool {
	for _, g := range pqGroups {
		if g == c {
			return true
		}
	}
	return false
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS1.3"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS10:
		return "TLS1.0"
	}
	return fmt.Sprintf("0x%04x", v)
}

// handshake connects with the given groups (nil = Go's defaults, which put
// X25519MLKEM768 first) and returns the connection state.
func handshake(addr, host, starttls string, groups []tls.CurveID, timeout time.Duration) (tls.ConnectionState, error) {
	cfg := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, // we verify the chain ourselves below, to report the chain as served
		MinVersion:         tls.VersionTLS10,
		CurvePreferences:   groups,
	}
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	switch starttls {
	case "":
		tc := tls.Client(conn, cfg)
		if err := tc.Handshake(); err != nil {
			return tls.ConnectionState{}, err
		}
		return tc.ConnectionState(), nil
	case "smtp":
		c, err := smtp.NewClient(conn, host)
		if err != nil {
			return tls.ConnectionState{}, err
		}
		if err := c.Hello("where-rsa-hides.invalid"); err != nil {
			return tls.ConnectionState{}, err
		}
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return tls.ConnectionState{}, fmt.Errorf("server does not offer STARTTLS")
		}
		if err := c.StartTLS(cfg); err != nil {
			return tls.ConnectionState{}, err
		}
		st, _ := c.TLSConnectionState()
		c.Quit()
		return st, nil
	}
	return tls.ConnectionState{}, fmt.Errorf("unknown --starttls %q (only smtp)", starttls)
}

func scanTLS(target, starttls string, timeout time.Duration) []Result {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		host, port = target, "443"
		if starttls == "smtp" {
			port = "587"
		}
	}
	addr := net.JoinHostPort(host, port)
	st, err := handshake(addr, host, starttls, nil, timeout)
	if err != nil {
		return []Result{{Check: "tls", Target: target, Item: "handshake", Severity: "error", Note: errText(err)}}
	}
	var out []Result

	ver := Result{Check: "tls-version", Target: target, Item: "protocol", Algorithm: tlsVersionName(st.Version), Severity: "ok"}
	switch {
	case st.Version < tls.VersionTLS12:
		ver.Severity, ver.Note = "high", "TLS before 1.2"
	case st.Version == tls.VersionTLS12:
		ver.Severity, ver.Note = "medium", "no TLS 1.3, so no hybrid post-quantum key exchange"
	}
	out = append(out, ver)

	kex := Result{Check: "tls-kex", Target: target, Item: "key exchange", Algorithm: st.CurveID.String()}
	if isPQGroup(st.CurveID) {
		kex.Severity, kex.Note = "ok", "hybrid post-quantum key exchange negotiated"
	} else if st.Version == tls.VersionTLS13 {
		// The server picked a classical group although we offered PQ first.
		// Ask again with only PQ groups to tell "unsupported" from "not preferred".
		pst, err := handshake(addr, host, starttls, pqGroups, timeout)
		// A TLS alert from the server ("remote error") means it refused every
		// PQ group we offered. Anything else (timeout, reset) proves nothing.
		var opErr *net.OpError
		refused := errors.As(err, &opErr) && opErr.Op == "remote error"
		switch {
		case err == nil && isPQGroup(pst.CurveID):
			kex.Severity, kex.Note = "medium", "hybrid PQ ("+pst.CurveID.String()+") works when offered alone, but the server chose a classical group when both were offered"
		case err == nil || refused:
			kex.Severity, kex.Note = "medium", "no hybrid PQ key exchange from this client: recorded traffic is exposed to harvest-now-decrypt-later"
		default:
			kex.Severity, kex.Note = "error", "classical group negotiated; the PQ-only retry failed without a TLS alert, so support is undetermined: "+errText(err)
		}
	} else {
		kex.Severity, kex.Note = "medium", "classical key exchange only"
	}
	out = append(out, kex)

	certs := st.PeerCertificates
	verifyNote := ""
	if len(certs) > 0 {
		inter := x509.NewCertPool()
		for _, c := range certs[1:] {
			inter.AddCert(c)
		}
		if _, err := certs[0].Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter}); err != nil {
			verifyNote = "; chain does not verify: " + err.Error()
		}
	}
	for i, c := range certs {
		item := "leaf " + c.Subject.CommonName
		if i > 0 {
			item = "intermediate " + c.Subject.CommonName
		}
		if i == 0 && c.Subject.CommonName == "" && len(c.DNSNames) > 0 {
			item = "leaf " + c.DNSNames[0]
		}
		r := Result{Check: "tls-cert", Target: target, Item: item}
		switch k := c.PublicKey.(type) {
		case *rsa.PublicKey:
			r.Algorithm, r.Bits = "RSA", k.N.BitLen()
			r.Severity = rsaSeverity(r.Bits)
			if i == 0 {
				r.Note = rsaNote(r.Bits, "certificate key") + "; an ECDSA certificate is a config change"
			} else {
				r.Note = "chosen by the CA; " + rsaNote(r.Bits, "CA key")
				if r.Severity == "low" {
					r.Severity = "info"
				}
			}
		case *ecdsa.PublicKey:
			r.Algorithm, r.Bits = "ECDSA "+k.Curve.Params().Name, k.Curve.Params().BitSize
			r.Severity, r.Note = "info", "not post-quantum either"
		case ed25519.PublicKey:
			r.Algorithm, r.Bits = "Ed25519", 256
			r.Severity, r.Note = "info", "not post-quantum either"
		default:
			r.Algorithm = fmt.Sprintf("%T", k)
			r.Severity = "info"
		}
		r.Note += "; signed with " + c.SignatureAlgorithm.String()
		if i == 0 {
			r.Note += verifyNote
		}
		r.Note = strings.TrimPrefix(r.Note, "; ")
		out = append(out, r)
	}
	return out
}

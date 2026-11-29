package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func find(t *testing.T, rs []Result, check, itemPrefix string) Result {
	t.Helper()
	for _, r := range rs {
		if r.Check == check && strings.HasPrefix(r.Item, itemPrefix) {
			return r
		}
	}
	t.Fatalf("no %s/%s row in %+v", check, itemPrefix, rs)
	return Result{}
}

func nameList(s string) []byte {
	b := make([]byte, 4+len(s))
	binary.BigEndian.PutUint32(b, uint32(len(s)))
	copy(b[4:], s)
	return b
}

func TestParseKexInit(t *testing.T) {
	p := append([]byte{20}, make([]byte, 16)...)
	p = append(p, nameList("mlkem768x25519-sha256,curve25519-sha256")...)
	p = append(p, nameList("ssh-ed25519,rsa-sha2-512")...)
	ki, err := parseKexInit(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(ki.Kex) != 2 || ki.HostKeys[1] != "rsa-sha2-512" {
		t.Fatalf("got %+v", ki)
	}
	if _, err := parseKexInit([]byte{21, 0}); err == nil {
		t.Fatal("non-KEXINIT accepted")
	}
}

// startSSH runs an in-process SSH server with one host key and the given
// key exchanges, so the ssh check is tested against a server that can fail it.
func startSSH(t *testing.T, signer ssh.Signer, kex []string) string {
	t.Helper()
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.KeyExchanges = kex
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				ssh.NewServerConn(c, cfg)
				c.Close()
			}()
		}
	}()
	return ln.Addr().String()
}

func TestSSHWeakServer(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 1024)
	s, _ := ssh.NewSignerFromKey(k)
	addr := startSSH(t, s, []string{"curve25519-sha256"})
	rs := scanSSH(addr, 5*time.Second)
	if r := find(t, rs, "ssh-kex", "key exchange"); r.Severity != "medium" {
		t.Fatalf("kex: %+v", r)
	}
	if r := find(t, rs, "ssh-hostkey", "host key"); r.Algorithm != "ssh-rsa" || r.Bits != 1024 || r.Severity != "high" {
		t.Fatalf("host key: %+v", r)
	}
	if exitCode(rs, "medium") != 1 {
		t.Fatal("CI mode would pass a weak server")
	}
}

func TestSSHStrongServer(t *testing.T) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(k)
	addr := startSSH(t, s, []string{"mlkem768x25519-sha256"})
	rs := scanSSH(addr, 5*time.Second)
	if r := find(t, rs, "ssh-kex", "key exchange"); r.Severity != "ok" || r.Algorithm != "mlkem768x25519-sha256" {
		t.Fatalf("kex: %+v", r)
	}
	if r := find(t, rs, "ssh-hostkey", "host key"); r.Algorithm != "ssh-ed25519" || r.Severity != "info" {
		t.Fatalf("host key: %+v", r)
	}
	if exitCode(rs, "medium") != 0 {
		t.Fatalf("CI mode fails a clean server: %+v", rs)
	}
}

func selfSigned(t *testing.T, key any, pub any) tls.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"localhost"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func startTLS(t *testing.T, cert tls.Certificate, groups []tls.CurveID, maxVer uint16) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: groups, MaxVersion: maxVer})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	return ln.Addr().String()
}

func TestTLSHybridAndRSA(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	addr := startTLS(t, selfSigned(t, k, &k.PublicKey), nil, 0)
	rs := scanTLS(addr, "", 5*time.Second)
	if r := find(t, rs, "tls-kex", "key exchange"); r.Severity != "ok" || r.Algorithm != "X25519MLKEM768" {
		t.Fatalf("kex: %+v", r)
	}
	if r := find(t, rs, "tls-cert", "leaf"); r.Algorithm != "RSA" || r.Bits != 2048 || r.Severity != "low" {
		t.Fatalf("cert: %+v", r)
	}
}

func TestTLSClassicalOnly(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	addr := startTLS(t, selfSigned(t, k, &k.PublicKey), []tls.CurveID{tls.X25519}, 0)
	rs := scanTLS(addr, "", 5*time.Second)
	if r := find(t, rs, "tls-kex", "key exchange"); r.Severity != "medium" || r.Algorithm != "X25519" {
		t.Fatalf("kex: %+v", r)
	}
	if r := find(t, rs, "tls-cert", "leaf"); r.Algorithm != "ECDSA P-256" || r.Severity != "info" {
		t.Fatalf("cert: %+v", r)
	}
}

func TestTLS12(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	addr := startTLS(t, selfSigned(t, k, &k.PublicKey), nil, tls.VersionTLS12)
	rs := scanTLS(addr, "", 5*time.Second)
	if r := find(t, rs, "tls-version", "protocol"); r.Severity != "medium" {
		t.Fatalf("version: %+v", r)
	}
	if r := find(t, rs, "tls-kex", "key exchange"); r.Severity != "medium" {
		t.Fatalf("kex: %+v", r)
	}
}

func TestParseDKIM(t *testing.T) {
	k1024, _ := rsa.GenerateKey(rand.Reader, 1024)
	k2048, _ := rsa.GenerateKey(rand.Reader, 2048)
	pkix1024, _ := x509.MarshalPKIXPublicKey(&k1024.PublicKey)
	pkcs1 := x509.MarshalPKCS1PublicKey(&k2048.PublicKey)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	b := base64.StdEncoding.EncodeToString
	p := b(pkix1024)
	cases := []struct {
		rec  string
		kt   string
		bits int
		rev  bool
	}{
		{"v=DKIM1; k=rsa; p=" + p[:20] + " " + p[20:], "rsa", 1024, false}, // whitespace inside p= is allowed
		{"v=DKIM1; p=" + b(pkcs1), "rsa", 2048, false},
		{"v=DKIM1; k=ed25519; p=" + b(edPub), "ed25519", 256, false},
		{"v=DKIM1; k=rsa; p=", "rsa", 0, true},
	}
	for _, c := range cases {
		got, err := parseDKIM(c.rec)
		if err != nil || got.KeyType != c.kt || got.Bits != c.bits || got.Revoked != c.rev {
			t.Fatalf("%q: got %+v err %v", c.rec[:30], got, err)
		}
	}
	if _, err := parseDKIM("v=spf1 -all"); err == nil {
		t.Fatal("SPF record parsed as DKIM")
	}
}

func jwtWith(header string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(header)) + ".e30.sig"
}

func TestJWT(t *testing.T) {
	cases := map[string]string{
		`{"alg":"none"}`:      "high",
		`{"alg":"HS256"}`:     "info",
		`{"alg":"RS256"}`:     "low",
		`{"alg":"PS512"}`:     "low",
		`{"alg":"ES256"}`:     "info",
		`{"alg":"EdDSA"}`:     "info",
		`{"alg":"ML-DSA-65"}`: "ok",
	}
	for h, want := range cases {
		if got := classifyJWT("t", 1, jwtWith(h)); got.Severity != want {
			t.Fatalf("%s: got %s want %s", h, got.Severity, want)
		}
	}
	jwe := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RSA-OAEP-256","enc":"A256GCM"}`)) + ".a.b.c.d"
	if got := classifyJWT("t", 1, jwe); got.Severity != "medium" {
		t.Fatalf("JWE RSA-OAEP: %+v", got)
	}
	jwe = base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"dir","enc":"A256CBC-HS512"}`)) + ".a.b.c.d"
	if got := classifyJWT("t", 1, jwe); got.Severity != "info" {
		t.Fatalf("JWE dir: %+v", got)
	}
}

func TestJWK(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	n := base64.RawURLEncoding.EncodeToString(k.N.Bytes())
	if r := classifyJWK("u", jwk{Kty: "RSA", Alg: "RS256", N: n}); r.Bits != 2048 || r.Severity != "low" {
		t.Fatalf("%+v", r)
	}
	if r := classifyJWK("u", jwk{Kty: "RSA", Alg: "RSA-OAEP", N: n, Use: "enc"}); r.Severity != "medium" {
		t.Fatalf("%+v", r)
	}
	if r := classifyJWK("u", jwk{Kty: "OKP", Crv: "Ed25519"}); r.Severity != "info" {
		t.Fatalf("%+v", r)
	}
}

func TestKeys(t *testing.T) {
	dir := t.TempDir()
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	blk, err := ssh.MarshalPrivateKey(edPriv, "test")
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "id_ed25519"), pem.EncodeToMemory(blk), 0600)
	edSSH, _ := ssh.NewPublicKey(edPriv.Public())
	os.WriteFile(filepath.Join(dir, "id_ed25519.pub"), ssh.MarshalAuthorizedKey(edSSH), 0644)

	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	os.WriteFile(filepath.Join(dir, "id_rsa"), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rk)}), 0600)
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	smallSSH, _ := ssh.NewPublicKey(&small.PublicKey)
	auth := `from="10.0.0.0/8",no-pty ` + string(ssh.MarshalAuthorizedKey(smallSSH)) + "# comment\n" + string(ssh.MarshalAuthorizedKey(edSSH))
	os.WriteFile(filepath.Join(dir, "authorized_keys"), []byte(auth), 0600)

	rs := scanKeys([]string{dir})
	if len(rs) != 4 {
		t.Fatalf("want 4 rows (ed25519 private, rsa private, 2 authorized), got %d: %+v", len(rs), rs)
	}
	for _, r := range rs {
		if strings.Contains(r.Note, "PRIVATE") || strings.Contains(r.Item, "BEGIN") {
			t.Fatal("private material in output")
		}
	}
	if r := find(t, rs, "ssh-authorized", "line 1"); r.Bits != 1024 || r.Severity != "high" {
		t.Fatalf("%+v", r)
	}
	if r := find(t, rs, "ssh-userkey", "private key"); r.Severity == "error" {
		t.Fatalf("%+v", r)
	}
}

func TestExitCode(t *testing.T) {
	rs := []Result{{Severity: "low"}, {Severity: "info"}}
	if exitCode(rs, "medium") != 0 || exitCode(rs, "low") != 1 {
		t.Fatal("threshold")
	}
	if exitCode(append(rs, Result{Severity: "error"}), "medium") != 3 {
		t.Fatal("errors must not pass silently")
	}
}

func TestTableEscapesTerminalControls(t *testing.T) {
	evil := "evil\x1b]0;pwned\x07\x1b[2J\u009b31m\u202egnp.exe\tcol\nrow\xff" + strings.Repeat("A", 500)
	var b strings.Builder
	writeTable(&b, newReport([]Result{{Check: "tls-cert", Target: evil, Item: evil, Algorithm: evil, Severity: "info", Note: evil}}))
	out := b.String()
	for _, bad := range []string{"\x1b", "\x07", "\u009b", "\u202e", "\xff", "\tcol", "\nrow"} {
		if strings.Contains(out, bad) {
			t.Fatalf("raw %q reached the table output", bad)
		}
	}
	if !strings.Contains(out, `evil\x1b]0;pwned\x07`) || !strings.Contains(out, "\\u202e") {
		t.Fatalf("escapes not visible: %q", out)
	}
	if strings.Contains(out, strings.Repeat("A", 300)) {
		t.Fatal("field not capped")
	}
}

func TestErrorsAreNotClean(t *testing.T) {
	// A JWE header without enc, an unknown JWE alg, a malformed DKIM key and a
	// missing key path must surface as rows, never vanish.
	jwe := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RSA-OAEP"}`)) + ".a.b.c.d"
	if r := classifyJWT("t", 1, jwe); r.Severity != "error" {
		t.Fatalf("JWE without enc: %+v", r)
	}
	jwe = base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"XYZ","enc":"A256GCM"}`)) + ".a.b.c.d"
	if r := classifyJWT("t", 1, jwe); !strings.Contains(r.Note, "unrecognised") {
		t.Fatalf("unknown JWE alg: %+v", r)
	}
	if _, err := parseDKIM("v=DKIM1; k=rsa; p=bm90IGEga2V5"); err == nil || errors.Is(err, errNotDKIM) {
		t.Fatalf("malformed DKIM key not reported: %v", err)
	}
	rs := scanKeys([]string{filepath.Join(t.TempDir(), "missing")})
	if len(rs) != 1 || rs[0].Severity != "error" || exitCode(rs, "medium") != 3 {
		t.Fatalf("missing path: %+v", rs)
	}
	f := filepath.Join(t.TempDir(), "tokens")
	os.WriteFile(f, []byte(jwtWith(`{"alg":"HS256"}`)+" "+strings.Repeat("x", 2<<20)), 0600)
	rs = scanJWTInputs([]string{f})
	if exitCode(rs, "medium") != 3 {
		t.Fatalf("oversized input passed silently: %+v", rs)
	}
	if r := classifyJWK("u", jwk{Kty: "AKP", Alg: "ML-DSA-65"}); r.Severity != "ok" {
		t.Fatalf("%+v", r)
	}
	if r := classifyJWK("u", jwk{Kty: "AKP", Alg: "nope"}); r.Severity == "ok" {
		t.Fatalf("%+v", r)
	}
}

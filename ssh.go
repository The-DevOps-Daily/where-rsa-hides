package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

type kexInit struct {
	Kex      []string
	HostKeys []string
}

// readServerKexInit does the version exchange and reads the server's first,
// unencrypted SSH_MSG_KEXINIT, which lists every algorithm the server accepts.
func readServerKexInit(conn net.Conn) (banner string, ki kexInit, err error) {
	if _, err = io.WriteString(conn, "SSH-2.0-where_rsa_hides_"+version+"\r\n"); err != nil {
		return
	}
	br := bufio.NewReader(conn)
	for i := 0; i < 32; i++ {
		var line string
		line, err = br.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, "SSH-") {
			banner = line
			break
		}
	}
	if banner == "" {
		err = errors.New("no SSH version line")
		return
	}
	var hdr [5]byte
	if _, err = io.ReadFull(br, hdr[:]); err != nil {
		return
	}
	plen := binary.BigEndian.Uint32(hdr[:4])
	pad := int(hdr[4])
	if plen < 2 || plen > 256*1024 || pad >= int(plen) {
		err = fmt.Errorf("bad packet length %d", plen)
		return
	}
	body := make([]byte, plen-1)
	if _, err = io.ReadFull(br, body); err != nil {
		return
	}
	ki, err = parseKexInit(body[:len(body)-pad])
	return
}

func parseKexInit(p []byte) (kexInit, error) {
	var ki kexInit
	if len(p) < 17 || p[0] != 20 {
		return ki, errors.New("first packet is not KEXINIT")
	}
	p = p[17:]
	lists := make([][]string, 0, 2)
	for i := 0; i < 2; i++ {
		if len(p) < 4 {
			return ki, errors.New("short KEXINIT")
		}
		n := binary.BigEndian.Uint32(p[:4])
		p = p[4:]
		if uint32(len(p)) < n {
			return ki, errors.New("short name-list")
		}
		s := string(p[:n])
		p = p[n:]
		if s == "" {
			lists = append(lists, nil)
		} else {
			lists = append(lists, strings.Split(s, ","))
		}
	}
	ki.Kex, ki.HostKeys = lists[0], lists[1]
	return ki, nil
}

var pqKex = []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384"}

func has(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

var opensshVer = regexp.MustCompile(`OpenSSH_(\d+)\.(\d+)`)

func scanSSH(target string, timeout time.Duration) []Result {
	addr := target
	if _, _, err := net.SplitHostPort(target); err != nil {
		addr = net.JoinHostPort(target, "22")
	}
	errRow := func(err error) []Result {
		return []Result{{Check: "ssh", Target: target, Item: "connect", Severity: "error", Note: errText(err)}}
	}
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return errRow(err)
	}
	conn.SetDeadline(time.Now().Add(timeout))
	banner, ki, err := readServerKexInit(conn)
	conn.Close()
	if err != nil {
		return errRow(err)
	}

	var out []Result
	verNote := ""
	if m := opensshVer.FindStringSubmatch(banner); m != nil {
		major, _ := strconv.Atoi(m[1])
		minor, _ := strconv.Atoi(m[2])
		if major < 9 || (major == 9 && minor < 9) {
			verNote = "OpenSSH before 9.9: no mlkem768x25519-sha256 (default from 10.0)"
		}
	}
	out = append(out, Result{Check: "ssh-version", Target: target, Item: "banner", Algorithm: strings.TrimPrefix(banner, "SSH-2.0-"), Severity: "info", Note: verNote})

	var pq []string
	for _, k := range pqKex {
		if has(ki.Kex, k) {
			pq = append(pq, k)
		}
	}
	if len(pq) > 0 {
		note := "hybrid post-quantum key exchange offered"
		if !has(pq, "mlkem768x25519-sha256") {
			note += "; only sntrup761, mlkem768x25519 needs OpenSSH 9.9+"
		}
		out = append(out, Result{Check: "ssh-kex", Target: target, Item: "key exchange", Algorithm: strings.Join(pq, ","), Severity: "ok", Note: note})
	} else {
		out = append(out, Result{Check: "ssh-kex", Target: target, Item: "key exchange", Algorithm: "none post-quantum", Severity: "medium", Note: "no hybrid PQ key exchange: recorded sessions are exposed to harvest-now-decrypt-later"})
	}
	if has(ki.HostKeys, "ssh-rsa") {
		out = append(out, Result{Check: "ssh-hostkey", Target: target, Item: "signature", Algorithm: "ssh-rsa", Severity: "medium", Note: "server advertises RSA/SHA-1 host key signatures"})
	}
	if has(ki.HostKeys, "ssh-dss") {
		out = append(out, Result{Check: "ssh-hostkey", Target: target, Item: "host key", Algorithm: "ssh-dss", Bits: 1024, Severity: "high", Note: "server advertises a DSA host key (not probed): removed from OpenSSH 10.0"})
	}

	// One probe per key family. The server only proves which key it holds
	// for an algorithm when the client asks for that algorithm alone.
	probes := []struct {
		family string
		algos  []string
	}{
		{"ed25519", []string{ssh.KeyAlgoED25519}},
		{"ecdsa-p256", []string{ssh.KeyAlgoECDSA256}},
		{"ecdsa-p384", []string{ssh.KeyAlgoECDSA384}},
		{"ecdsa-p521", []string{ssh.KeyAlgoECDSA521}},
		{"rsa", []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}},
		{"mldsa-44", []string{"ssh-mldsa-44"}},
		{"mldsa-65", []string{"ssh-mldsa-65"}},
		{"mldsa-87", []string{"ssh-mldsa-87"}},
	}
	for _, p := range probes {
		algo := ""
		for _, a := range p.algos {
			if has(ki.HostKeys, a) {
				algo = a
				break
			}
		}
		if algo == "" {
			continue
		}
		key, err := fetchHostKey(addr, algo, timeout)
		if err != nil {
			out = append(out, Result{Check: "ssh-hostkey", Target: target, Item: "host key", Algorithm: algo, Severity: "error", Note: errText(err)})
			continue
		}
		out = append(out, classifySSHKey("ssh-hostkey", target, "host key "+ssh.FingerprintSHA256(key), key))
	}
	for _, h := range ki.HostKeys {
		// OpenSSH's composite ML-DSA-44 + Ed25519 (ssh-mldsa44-ed25519) is not
		// in x/crypto, so it is reported from the algorithm list, not probed.
		if strings.Contains(h, "mldsa") && !strings.HasPrefix(h, "ssh-mldsa-") {
			out = append(out, Result{Check: "ssh-hostkey", Target: target, Item: "host key", Algorithm: h, Severity: "ok", Note: "post-quantum composite signature offered (not probed)"})
		}
	}
	for _, h := range ki.HostKeys {
		if strings.Contains(h, "-cert-v01@openssh.com") {
			out = append(out, Result{Check: "ssh-hostkey", Target: target, Item: "host certificate", Algorithm: h, Severity: "info", Note: "host certificates offered"})
			break
		}
	}
	return out
}

var errGotKey = errors.New("host key captured")

func fetchHostKey(addr, algo string, timeout time.Duration) (ssh.PublicKey, error) {
	var got ssh.PublicKey
	cfg := &ssh.ClientConfig{
		User:              "where-rsa-hides",
		HostKeyAlgorithms: []string{algo},
		Timeout:           timeout,
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			got = k
			return errGotKey
		},
	}
	c, err := ssh.Dial("tcp", addr, cfg)
	if c != nil {
		c.Close()
	}
	if got != nil {
		return got, nil
	}
	if err == nil {
		err = errors.New("no host key seen")
	}
	return nil, err
}

// classifySSHKey turns a public key into a row. Used for host keys and user keys.
func classifySSHKey(check, target, item string, key ssh.PublicKey) Result {
	r := Result{Check: check, Target: target, Item: item, Algorithm: key.Type()}
	what := "host key"
	if check != "ssh-hostkey" {
		what = "user key"
	}
	if ck, ok := key.(ssh.CryptoPublicKey); ok {
		switch k := ck.CryptoPublicKey().(type) {
		case *rsa.PublicKey:
			r.Bits = k.N.BitLen()
			r.Severity = rsaSeverity(r.Bits)
			r.Note = rsaNote(r.Bits, what)
			return r
		case *ecdsa.PublicKey:
			r.Bits = k.Curve.Params().BitSize
		}
	}
	switch {
	case key.Type() == ssh.KeyAlgoDSA:
		r.Bits = 1024
		r.Severity = "high"
		r.Note = "DSA: removed from OpenSSH 10.0"
	case strings.HasPrefix(key.Type(), "ssh-mldsa"):
		r.Severity = "ok"
		r.Note = "ML-DSA (FIPS 204): post-quantum signature"
	case strings.Contains(key.Type(), "ed25519"):
		r.Bits = 256
		r.Severity = "info"
		r.Note = "Ed25519: smaller and faster than RSA, but not post-quantum either"
	default:
		r.Severity = "info"
		r.Note = "elliptic curve: not post-quantum either"
	}
	return r
}

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
)

// opensshPublicFromPrivate reads the public key from the unencrypted header of
// an "OPENSSH PRIVATE KEY" block. The private part is never decrypted.
func opensshPublicFromPrivate(der []byte) (ssh.PublicKey, error) {
	magic := []byte("openssh-key-v1\x00")
	if !bytes.HasPrefix(der, magic) {
		return nil, errors.New("not openssh-key-v1")
	}
	p := der[len(magic):]
	readString := func() ([]byte, error) {
		if len(p) < 4 {
			return nil, errors.New("short key")
		}
		n := binary.BigEndian.Uint32(p)
		p = p[4:]
		if uint32(len(p)) < n {
			return nil, errors.New("short key")
		}
		s := p[:n]
		p = p[n:]
		return s, nil
	}
	for i := 0; i < 3; i++ { // ciphername, kdfname, kdfoptions
		if _, err := readString(); err != nil {
			return nil, err
		}
	}
	if len(p) < 4 {
		return nil, errors.New("short key")
	}
	p = p[4:] // number of keys
	pub, err := readString()
	if err != nil {
		return nil, err
	}
	return ssh.ParsePublicKey(pub)
}

type privInfo struct {
	alg  string
	bits int
	pub  ssh.PublicKey
}

func inspectPrivate(data []byte) (privInfo, error) {
	blk, _ := pem.Decode(data)
	if blk == nil {
		return privInfo{}, errors.New("no PEM block")
	}
	encrypted := strings.Contains(blk.Headers["Proc-Type"], "ENCRYPTED")
	switch blk.Type {
	case "OPENSSH PRIVATE KEY":
		pub, err := opensshPublicFromPrivate(blk.Bytes)
		if err != nil {
			return privInfo{}, err
		}
		return privInfo{pub: pub}, nil
	case "RSA PRIVATE KEY":
		if encrypted {
			return privInfo{alg: "ssh-rsa (PEM, encrypted)"}, nil
		}
		k, err := x509.ParsePKCS1PrivateKey(blk.Bytes)
		if err != nil {
			return privInfo{alg: "ssh-rsa (PEM)"}, nil
		}
		pub, _ := ssh.NewPublicKey(&k.PublicKey)
		return privInfo{pub: pub}, nil
	case "DSA PRIVATE KEY":
		return privInfo{alg: ssh.KeyAlgoDSA, bits: 1024}, nil
	case "EC PRIVATE KEY":
		if encrypted {
			return privInfo{alg: "ecdsa (PEM, encrypted)"}, nil
		}
		k, err := x509.ParseECPrivateKey(blk.Bytes)
		if err != nil {
			return privInfo{alg: "ecdsa (PEM)"}, nil
		}
		pub, _ := ssh.NewPublicKey(&k.PublicKey)
		return privInfo{pub: pub}, nil
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return privInfo{}, err
		}
		var pk any
		switch v := k.(type) {
		case *rsa.PrivateKey:
			pk = &v.PublicKey
		case *ecdsa.PrivateKey:
			pk = &v.PublicKey
		case ed25519.PrivateKey:
			pk = v.Public()
		}
		pub, err := ssh.NewPublicKey(pk)
		if err != nil {
			return privInfo{}, err
		}
		return privInfo{pub: pub}, nil
	case "ENCRYPTED PRIVATE KEY":
		return privInfo{alg: "unknown (PKCS#8, encrypted)"}, nil
	}
	return privInfo{}, fmt.Errorf("PEM type %q is not a private key", blk.Type)
}

func scanKeys(paths []string) []Result {
	var files []string
	var out []Result
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			out = append(out, Result{Check: "ssh-userkey", Target: p, Item: "read", Severity: "error", Note: err.Error()})
			continue
		}
		if !st.IsDir() {
			files = append(files, p)
			continue
		}
		ents, err := os.ReadDir(p)
		if err != nil {
			out = append(out, Result{Check: "ssh-userkey", Target: p, Item: "read", Severity: "error", Note: err.Error()})
		}
		for _, e := range ents {
			if e.Type().IsRegular() {
				files = append(files, filepath.Join(p, e.Name()))
			}
		}
	}
	privFP := map[string]bool{}
	var pubs []string
	for _, f := range files {
		base := filepath.Base(f)
		if strings.HasPrefix(base, "known_hosts") || base == "config" {
			continue
		}
		data, err := os.ReadFile(f)
		if err != nil {
			out = append(out, Result{Check: "ssh-userkey", Target: f, Item: "read", Severity: "error", Note: err.Error()})
			continue
		}
		if len(data) > 1<<20 {
			continue
		}
		switch {
		case strings.HasPrefix(base, "authorized_keys"):
			lines := strings.Split(string(data), "\n")
			for i, l := range lines {
				l = strings.TrimSpace(l)
				if l == "" || strings.HasPrefix(l, "#") {
					continue
				}
				k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(l))
				if err != nil {
					out = append(out, Result{Check: "ssh-authorized", Target: f, Item: fmt.Sprintf("line %d", i+1), Severity: "error", Note: "cannot parse"})
					continue
				}
				out = append(out, classifySSHKey("ssh-authorized", f, fmt.Sprintf("line %d %s", i+1, ssh.FingerprintSHA256(k)), k))
			}
		case strings.HasSuffix(base, ".pub"):
			pubs = append(pubs, f)
		case bytes.Contains(data, []byte("-----BEGIN")) && bytes.Contains(data, []byte("PRIVATE KEY-----")):
			info, err := inspectPrivate(data)
			if err != nil {
				out = append(out, Result{Check: "ssh-userkey", Target: f, Item: "private key", Severity: "error", Note: err.Error()})
				continue
			}
			if info.pub != nil {
				privFP[ssh.FingerprintSHA256(info.pub)] = true
				out = append(out, classifySSHKey("ssh-userkey", f, "private key "+ssh.FingerprintSHA256(info.pub), info.pub))
			} else {
				r := Result{Check: "ssh-userkey", Target: f, Item: "private key", Algorithm: info.alg, Bits: info.bits, Severity: "low", Note: "type from PEM header only"}
				if info.alg == ssh.KeyAlgoDSA {
					r.Severity, r.Note = "high", "DSA: removed from OpenSSH 10.0"
				}
				out = append(out, r)
			}
		}
	}
	for _, f := range pubs {
		data, _ := os.ReadFile(f)
		k, _, _, _, err := ssh.ParseAuthorizedKey(data)
		if err != nil {
			continue
		}
		if privFP[ssh.FingerprintSHA256(k)] {
			continue // already reported through its private key
		}
		out = append(out, classifySSHKey("ssh-userkey", f, "public key "+ssh.FingerprintSHA256(k), k))
	}
	return out
}

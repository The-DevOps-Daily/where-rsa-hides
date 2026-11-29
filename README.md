# where-rsa-hides

```bash
go install github.com/The-DevOps-Daily/where-rsa-hides@latest

where-rsa-hides tls example.com
where-rsa-hides tls --starttls smtp smtp.example.com:587
where-rsa-hides ssh git.example.com
where-rsa-hides keys                 # ~/.ssh: your keys and authorized_keys
where-rsa-hides dkim example.com
where-rsa-hides jwks https://accounts.google.com/.well-known/openid-configuration
where-rsa-hides jwt - < token.txt    # header only, read from stdin
```

Or download a binary from [Releases](https://github.com/The-DevOps-Daily/where-rsa-hides/releases). Needs Go 1.26+ to build.

A small scanner that finds where RSA is still used in a stack, and where a connection still uses a key exchange that is not post-quantum. It reads only what a server shows to any client, or files you point it at. It never prints private keys, JWT payloads or signatures.

Companion repo for the DevOps Daily post [Where RSA Still Hides in Your Stack](https://devops-daily.com/posts/where-rsa-still-hides-in-your-stack).

## What each check reports

| Command | Reports | How |
|---|---|---|
| `ssh` | Server banner, the size of each RSA, ECDSA and Ed25519 host key, whether `ssh-rsa` (SHA-1) signatures, `ssh-dss` or ML-DSA keys are advertised, and hybrid PQ key exchange (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`) | Reads the server's first KEXINIT, then one handshake per host key family, stopped before authentication. Advertised-only algorithms are marked "not probed" |
| `keys` | Type and size of private keys (from the public part or the PEM header, never decrypted), `.pub` files and every `authorized_keys` line, with fingerprints | Local files |
| `tls` | TLS version, negotiated group, and each certificate in the served chain (key type, size, signature algorithm) | Go `crypto/tls`, which offers X25519MLKEM768 first. If the server picks a classical group, a second handshake offers only PQ groups. A TLS alert there means "not supported from this client"; a reset or timeout is reported as an error, because it proves nothing |
| `dkim` | `k=` and key size of each selector found | TXT lookups for 40+ common selectors, or `--selectors` |
| `jwks` | `kty`, `alg`, `crv` and RSA modulus size per key. Accepts an OpenID configuration URL and follows `jwks_uri` | HTTPS GET |
| `jwt` | JWS `alg` or JWE `alg`/`enc` | Decodes the header only |

Amazon SES Easy DKIM uses random selectors that cannot be guessed. Pass them with `--selectors`. SMTP servers on port 25 often delay their banner: use `--timeout 60s`.

## Severity

| Level | Meaning | Examples |
|---|---|---|
| high | Weak today, without a quantum computer | RSA under 2048 bits, DSA, TLS before 1.2, JWT `alg: none`, DKIM RSA under 1024 |
| medium | Fix soon | No hybrid PQ key exchange, or PQ that the server only picks when nothing else is offered (recorded traffic is exposed to harvest-now-decrypt-later), TLS 1.2 only, advertised `ssh-rsa` SHA-1 signatures, DKIM RSA 1024 to 2047 bits, JWE with RSA or ECDH key transport |
| low | Fine today, plan the move | RSA 2048+ keys and certificates, RS256/PS256 tokens. NIST IR 8547 deprecates them after 2030 and disallows them after 2035 |
| info | Not RSA, or not yours to change | Ed25519, ECDSA, HMAC, a CA's RSA 2048+ intermediate |
| ok | Post-quantum | Hybrid ML-KEM or sntrup761 key exchange, ML-DSA keys |

Ed25519 and ECDSA are marked info, not ok: Shor's algorithm breaks elliptic curves too. Moving from RSA to Ed25519 gives smaller and faster keys; it does not make anything post-quantum.

## CI mode

```bash
where-rsa-hides tls --ci --fail-on medium api.example.com smtp.example.com:465
```

Exit codes: `0` nothing at or above `--fail-on` (default `medium`), `1` findings, `2` usage error, `3` a check could not run (when there are also findings, `1` wins). An unreachable target, an unreadable file or a malformed record is never reported as clean. `--json` writes a machine-readable report; error notes leave out IP addresses.

Not scored: certificate signature algorithms (shown in the note) and chain verification failures (shown in the leaf's note). A served chain often includes cross-signed roots that clients do not use.

## Results in this repo

- `results/public-2026-11-29/`: 20 large websites, 6 SMTP submission services, 3 mailbox providers' MX hosts, 4 Git hosts over SSH, DKIM selectors of 15 domains and 8 OpenID providers' JWKS. `summary.md` has the counts. Scanned from one network in Europe; CDN results can differ by region.
- `results/public-2026-11-29/crosscheck-*`: the website TLS results re-checked with OpenSSL 3.5.7 (`-groups X25519MLKEM768`): the PQ / not-PQ classification agrees for 20 of 20. GitLab's DSA host key confirmed with OpenSSH 9.2's own client.
- `results/public-2026-11-29-v0.1.1/`: the same scan, a few hours later, with 0.1.1. Same classifications, except that Bing, Microsoft 365 (587) and Outlook (25) now show as `error`: they close the connection on a PQ-only ClientHello instead of sending a TLS alert, and 0.1.1 no longer counts that as "not supported".
- `results/gomod-go-line.txt`: the same Go TLS server built with the same Go 1.27 toolchain, once with `go 1.23` in go.mod and once with `go 1.24`. Only the second negotiates X25519MLKEM768.

Re-run them:

```bash
go build -o where-rsa-hides .
./scripts/public-scan.sh
python3 scripts/summarize.py results/public-$(date -u +%F)
./demo/gomod-go-line/run.sh
```

## Tests

`go test ./...` starts in-process SSH and TLS servers that should fail the checks (RSA-1024 host key, classical-only key exchange, TLS 1.2) and servers that should pass, and checks the exit code in CI mode for both.

## License

MIT

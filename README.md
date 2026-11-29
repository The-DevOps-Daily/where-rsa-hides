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
| `ssh` | Server banner, every host key type and size, `ssh-rsa` (SHA-1) and `ssh-dss` still offered, hybrid PQ key exchange (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`) | Reads the server's first KEXINIT, then one handshake per host key type, stopped before authentication |
| `keys` | Type and size of private keys (from the public part or the PEM header, never decrypted), `.pub` files and every `authorized_keys` line, with fingerprints | Local files |
| `tls` | TLS version, negotiated group, and each certificate in the served chain (key type, size, signature) | Go `crypto/tls`, which offers X25519MLKEM768 first. If the server picks a classical group, a second handshake offers only PQ groups to tell "not supported" from "not preferred" |
| `dkim` | `k=` and key size of each selector found | TXT lookups for 40+ common selectors, or `--selectors` |
| `jwks` | `kty`, `alg`, `crv` and RSA modulus size per key. Accepts an OpenID configuration URL and follows `jwks_uri` | HTTPS GET |
| `jwt` | JWS `alg` or JWE `alg`/`enc` | Decodes the header only |

Amazon SES Easy DKIM uses random selectors that cannot be guessed. Pass them with `--selectors`. SMTP servers on port 25 often delay their banner: use `--timeout 60s`.

## Severity

| Level | Meaning | Examples |
|---|---|---|
| high | Weak today, without a quantum computer | RSA under 2048 bits, DSA, TLS before 1.2, JWT `alg: none`, DKIM RSA under 1024 |
| medium | Fix soon | No hybrid PQ key exchange (recorded traffic is exposed to harvest-now-decrypt-later), TLS 1.2 only, `ssh-rsa` SHA-1 signatures, DKIM RSA-1024, JWE with RSA or ECDH key transport |
| low | Fine today, plan the move | RSA 2048+ keys and certificates, RS256/PS256 tokens. NIST IR 8547 deprecates them after 2030 and disallows them after 2035 |
| info | Not RSA, but not post-quantum either | Ed25519, ECDSA, HMAC, a CA's RSA intermediate |
| ok | Post-quantum | Hybrid ML-KEM or sntrup761 key exchange, ML-DSA keys |

Ed25519 and ECDSA are marked info, not ok: Shor's algorithm breaks elliptic curves too. Moving from RSA to Ed25519 gives smaller and faster keys; it does not make anything post-quantum.

## CI mode

```bash
where-rsa-hides tls --ci --fail-on medium api.example.com smtp.example.com:465
```

Exit codes: `0` nothing at or above `--fail-on` (default `medium`), `1` findings, `2` usage error, `3` a check could not run. An unreachable target is never reported as clean. `--json` writes a machine-readable report.

## Results in this repo

- `results/public-2026-11-29/`: 20 large websites, 6 SMTP submission services, 3 mailbox providers' MX hosts, 4 Git hosts over SSH, DKIM selectors of 15 domains and 8 OpenID providers' JWKS. `summary.md` has the counts. Scanned from one network in Europe; CDN results can differ by region.
- `results/public-2026-11-29/crosscheck-*`: the TLS results re-checked with OpenSSL 3.5 (`-groups X25519MLKEM768`). 20 of 20 agree.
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

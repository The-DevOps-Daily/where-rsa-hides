#!/usr/bin/env python3
"""Summarise a results/public-<date>/ directory into counts per check."""
import collections, json, pathlib, sys

d = pathlib.Path(sys.argv[1])
rows = []
for f in sorted(d.glob("*.json")):
    rows += [dict(r, file=f.name) for r in json.load(open(f))["results"]]

def pq(file):
    k = [r for r in rows if r["file"] == file and r["check"] == "tls-kex"]
    ok = [r["target"] for r in k if r["severity"] == "ok"]
    pref = [r["target"] for r in k if r["severity"] == "low"]
    no = [r["target"] for r in k if r["severity"] == "medium"]
    return len(k), ok, pref, no

print(f"# Summary of {d.name}\n")
for f in ["tls-web.json", "tls-smtp-submission.json", "tls-smtp-mx.json"]:
    n, ok, pref, no = pq(f)
    errs = [r["target"] for r in rows if r["file"] == f and r["severity"] == "error"]
    print(f"## {f}\n- handshakes: {n}, hybrid PQ negotiated: {len(ok)}, supported but not preferred: {len(pref)}, none: {len(no)}, errors: {len(errs)}")
    print(f"- PQ: {', '.join(ok) or '-'}\n- not preferred: {', '.join(pref) or '-'}\n- none: {', '.join(no) or '-'}\n- errors: {', '.join(errs) or '-'}")
    leaves = [r for r in rows if r["file"] == f and r["check"] == "tls-cert" and r["item"].startswith("leaf")]
    c = collections.Counter(f'{r["algorithm"]} {r.get("bits", "")}'.strip() for r in leaves)
    print(f"- leaf keys: {dict(c)}\n")

print("## ssh.json")
for r in rows:
    if r["file"] == "ssh.json" and r["check"] in ("ssh-version", "ssh-kex", "ssh-hostkey", "ssh"):
        print(f'- {r["target"]}: {r["check"]} {r["algorithm"]} {r.get("bits", "")} {r["severity"]}')

print("\n## dkim.json")
by = collections.defaultdict(list)
for r in rows:
    if r["file"] == "dkim.json" and r["item"] != "summary" and r["severity"] != "error" and "revoked" not in r["note"]:
        by[r["target"]].append(f'{r["item"].removeprefix("selector ")}={r["algorithm"]}{r.get("bits", "")}')
c = collections.Counter()
for r in rows:
    if r["file"] == "dkim.json" and r["item"] != "summary" and r["severity"] != "error" and "revoked" not in r["note"]:
        c[f'{r["algorithm"]} {r.get("bits", "")}'] += 1
print(f"- keys found: {sum(c.values())} {dict(c)}")
rev = [r for r in rows if r["file"] == "dkim.json" and r["item"] != "summary" and "revoked" in r["note"]]
print(f"- revoked selectors (empty p=): {len(rev)}")
print(f"- domains with a key found: {len(by)}; with Ed25519: {sum(1 for v in by.values() if any('ed25519' in x for x in v))}")
for t, v in by.items():
    print(f"- {t}: {', '.join(v)}")

print("\n## jwks.json")
c = collections.Counter()
for r in rows:
    if r["file"] == "jwks.json":
        c[(r["target"].split("/")[2], r["algorithm"].split("/")[0], r.get("bits", 0), r["severity"])] += 1
for k, n in sorted(c.items()):
    print(f"- {k[0]}: {n} x {k[1]} {k[2] or ''} {k[3]}")

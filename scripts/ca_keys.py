"""Cache each intermediate CA's key algorithm to domains/ca-keys.json, parsed from served PEMs.

Build runs on Netlify without openssl, so key algorithms are resolved here (needs openssl) and
committed. Re-run after scans to pick up new CAs. Roots are not served, so their algorithms live
in the ROOT_ALGO table in ca.py instead.
"""
import json
import re
import subprocess
import sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent


def pem(one_line):
    body = re.sub(r"-----(BEGIN|END) CERTIFICATE-----|\s", "", one_line)
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(body[i:i + 64] for i in range(0, len(body), 64)) + "\n-----END CERTIFICATE-----\n"


def info(one_line):
    r = subprocess.run(["openssl", "x509", "-noout", "-text"], input=pem(one_line),
                       capture_output=True, text=True, timeout=10).stdout
    if "ASN1 OID" in r:
        m = re.search(r"ASN1 OID:\s*(\S+)", r)
        curve = {"prime256v1": "P-256", "secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}.get(m.group(1) if m else "", m.group(1) if m else "?")
        algo = f"ECDSA {curve}"
    else:
        m = re.search(r"Public-Key:\s*\((\d+) bit\)", r)
        algo = f"RSA {m.group(1) if m else '?'}"
    subj = re.search(r"^\s*Subject:.*$", r, re.M)
    o = re.search(r"\bO\s*=\s*([^,/\n]+)", subj.group(0)) if subj else None
    return {"algo": algo, "ca": "CA:TRUE" in r, "org": o.group(1).strip() if o else ""}


cn_pem = {}
for f in (root / "results").rglob("tls-cert.json"):
    ts = json.loads(f.read_text())
    chain, pems = {}, {}
    for t in ts:
        m = re.match(r"intermediate_cert_chain <#(\d+)>", t["id"])
        if m:
            chain[int(m.group(1))] = t["finding"].split(" <-- ")[0].strip()
        m = re.match(r"intermediate_cert <#(\d+)>", t["id"])
        if m:
            pems[int(m.group(1))] = t["finding"]
    for i, cn in chain.items():
        if i in pems:
            cn_pem.setdefault(cn, pems[i])

out = {}
for cn, p in cn_pem.items():
    try:
        out[cn] = info(p)
    except Exception:
        out[cn] = {"algo": "?", "ca": False}
(root / "domains/ca-keys.json").write_text(json.dumps(out, indent=0, sort_keys=True) + "\n")
print(f"{len(out)} CA key algorithms cached", file=sys.stderr)

#!/usr/bin/env python3
"""Run every served TLS leaf, published DKIM and DNSKEY key through badkeys.

Writes domains/badkeys.json: {host: {"tls": [checks], "dkim": {selector: [checks]},
"dnssec": [checks]}} for hosts with at least one flagged key. Needs
`badkeys --update-bl` run first.
"""
import json
import re
import subprocess
import textwrap
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import badkeys

root = Path(__file__).resolve().parent.parent
RES = root / "results"


def host_of(d):
    return ".".join(reversed(d.relative_to(RES).parts))


def tls_findings(certfile):
    try:
        data = json.loads(certfile.read_text())
    except (OSError, ValueError):
        return []
    pem = next((t["finding"] for t in data
                if t.get("id") == "cert" and "BEGIN CERTIFICATE" in str(t.get("finding", ""))), None)
    if not pem:
        return []
    try:
        return sorted(badkeys.checkcrt(pem).get("results", {}))
    except Exception:
        return []


def dkim_findings(domain, selectors):
    out = {}
    for sel in selectors:
        try:
            txt = subprocess.run(["dig", "+short", "TXT", f"{sel}._domainkey.{domain}"],
                                 capture_output=True, text=True, timeout=10).stdout
        except (OSError, subprocess.SubprocessError):
            continue
        joined = "".join(re.findall(r'"([^"]*)"', txt))
        m = re.search(r"p=([A-Za-z0-9+/=]+)", joined.replace(" ", ""))
        if not m or not m.group(1):
            continue
        pem = "-----BEGIN PUBLIC KEY-----\n" + "\n".join(textwrap.wrap(m.group(1), 64)) + "\n-----END PUBLIC KEY-----\n"
        try:
            f = sorted(badkeys.checkpubkey(pem).get("results", {}))
        except Exception:
            continue
        if f:
            out[sel] = f
    return out


def dnssec_findings(host):
    # DNSKEY answers are resolver-dependent; a public resolver returns them reliably.
    try:
        out = subprocess.run(["dig", "@1.1.1.1", "+short", "DNSKEY", host],
                             capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    found = []
    for line in out.splitlines():
        if len(line.split(maxsplit=3)) != 4:
            continue
        try:
            found += badkeys.checkdnskey(line, badkeys.defaultchecks).get("results", {})
        except Exception:
            continue
    return sorted(set(found))


def scan(d):
    host = host_of(d)
    entry = {}
    cert = d / "tls-cert.json"
    tls = tls_findings(cert) if cert.exists() else []
    if tls:
        entry["tls"] = tls
    ef = d / "email.json"
    if ef.exists():
        try:
            e = json.loads(ef.read_text())
        except (OSError, ValueError):
            e = {}
        sels = [x["selector"] for x in (e.get("dkim") or []) if x.get("selector")]
        if sels and e.get("domain"):
            dk = dkim_findings(e["domain"], sels)
            if dk:
                entry["dkim"] = dk
    df = d / "dns.json"
    if df.exists():
        try:
            dnssec = json.loads(df.read_text()).get("dnssec")
        except (OSError, ValueError):
            dnssec = False
        if dnssec:
            ds = dnssec_findings(host)
            if ds:
                entry["dnssec"] = ds
    return host, entry


def main():
    dirs = sorted({f.parent for f in RES.rglob("tls-cert.json")}
                  | {f.parent for f in RES.rglob("email.json")}
                  | {f.parent for f in RES.rglob("dns.json")})
    result = {}
    with ThreadPoolExecutor(max_workers=24) as ex:
        for host, entry in ex.map(scan, dirs):
            if entry:
                result[host] = entry
    (root / "domains" / "badkeys.json").write_text(json.dumps(result, indent=1, sort_keys=True) + "\n")
    print(f"Scanned {len(dirs)} hosts, {len(result)} with flagged keys")


if __name__ == "__main__":
    main()

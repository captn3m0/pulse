"""Map each scanned host's A/AAAA and each MX host's addresses to ASN, organisation and country.

Writes results/<host>/asn.json for every scanned host (from its dns.json) and every MX host (resolved
here with dig), except MX hosts of providers whose mail location is documented in hosting.py. Country
comes from DB-IP lite (CC BY 4.0), ASN from iptoasn.com (BGP, public domain); both are downloaded
each run and not committed. Needs dig; runs as a scheduled job and commits the result.
"""
import bisect
import csv
import gzip
import io
import ipaddress
import json
import subprocess
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path

from hosting import CDN_ASNS, mail_location

root = Path(__file__).resolve().parent.parent
RES = root / "results"
dns = sys.argv[1] if len(sys.argv) > 1 else "1.1.1.1"


def download(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "pulse-asn/1.0"}), timeout=180) as r:
        return gzip.decompress(r.read()).decode("utf-8")


def dbip_country():
    d = date.today()
    for y, m in ((d.year, d.month), (d.year - (d.month == 1), (d.month - 2) % 12 + 1)):
        try:
            return download(f"https://download.db-ip.com/free/dbip-country-lite-{y}-{m:02d}.csv.gz")
        except urllib.error.HTTPError as e:
            if e.code != 404:  # a new month's file appears partway into the month
                raise
    sys.exit("DB-IP country lite unavailable")


class Table:
    """Range lookup over start, end, then value columns (DB-IP CSV, or iptoasn TSV)."""

    def __init__(self, text, delimiter=","):
        rows = {4: [], 6: []}
        for row in csv.reader(io.StringIO(text), delimiter=delimiter, quoting=csv.QUOTE_MINIMAL if delimiter == "," else csv.QUOTE_NONE):
            a, b = ipaddress.ip_address(row[0]), ipaddress.ip_address(row[1])
            rows[a.version].append((int(a), int(b), row[2:]))
        for r in rows.values():
            r.sort()
        self.t = {v: (r, [x[0] for x in r]) for v, r in rows.items()}

    def get(self, ip):
        rows, starts = self.t[ip.version]
        i = bisect.bisect_right(starts, int(ip)) - 1
        return rows[i][2] if i >= 0 and rows[i][1] >= int(ip) else None


def dig(rrtype, name):
    try:
        out = subprocess.run(["dig", "+short", "+time=3", "+tries=2", f"@{dns}", rrtype, name + "."],
                             capture_output=True, text=True, timeout=20).stdout
    except Exception:
        return []
    return [ln for ln in out.split() if not ln.endswith(".")]


def addresses(xs):
    # Older scans stored dig timeout text among the addresses.
    out = set()
    for x in xs:
        try:
            out.add(str(ipaddress.ip_address(x)))
        except ValueError:
            pass
    return sorted(out)


def resolve(name):
    return name, addresses(dig("A", name) + dig("AAAA", name))


def path(host):
    return RES.joinpath(*reversed(host.split("."))) / "asn.json"


def main():
    country = Table(dbip_country())
    asn = Table(download("https://iptoasn.com/data/ip2asn-combined.tsv.gz"), "\t")
    with urllib.request.urlopen("https://ip-ranges.amazonaws.com/ip-ranges.json", timeout=60) as r:
        aws = json.load(r)
    anycast = {"CLOUDFRONT": "CloudFront", "GLOBALACCELERATOR": "AWS Global Accelerator"}
    aws_edge = [(ipaddress.ip_network(p.get("ip_prefix") or p["ipv6_prefix"]), anycast[p["service"]])
                for p in aws["prefixes"] + aws["ipv6_prefixes"] if p["service"] in anycast]
    hosts = {ln.split("\t")[0] for ln in (root / "domains/hosts.tsv").read_text().splitlines()[1:]}
    ips, mx = {}, set()
    for h in hosts:
        d = path(h).parent
        if (d / "dns.json").exists():
            j = json.loads((d / "dns.json").read_text())
            ips[h] = addresses(j.get("a", []) + j.get("aaaa", []))
        if (d / "email.json").exists():
            mx.update(m.rstrip(".").lower() for m in json.loads((d / "email.json").read_text()).get("mx", []) if "." in m)
    with ThreadPoolExecutor(16) as ex:
        for name, addrs in ex.map(resolve, sorted(m for m in mx - ips.keys() if not mail_location(m))):
            ips[name] = addrs

    def info(s):
        ip = ipaddress.ip_address(s)
        if not ip.is_global:
            return {"ip": s, "private": True}
        c, a = country.get(ip), asn.get(ip)
        e = {"ip": s, "cc": c[0] if c and c[0] != "ZZ" else None}
        if a and a[0] != "0":  # iptoasn: AS number, registered country, "HANDLE - Organisation"
            e.update(asn=int(a[0]), as_cc=a[1] if a[1] != "None" else None, org=a[2].split(" - ", 1)[-1])
            e["cdn"] = CDN_ASNS.get(e["asn"]) or next((x for n, x in aws_edge if n.version == ip.version and ip in n), None)
        return {k: v for k, v in e.items() if v is not None}

    written = set()
    for h, addrs in ips.items():
        if not addrs:
            continue
        f = path(h)
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(json.dumps({"ips": [info(s) for s in addrs]}, indent=2, sort_keys=True) + "\n")
        written.add(f)
    for f in RES.rglob("asn.json"):
        if f not in written:
            f.unlink()
    print(f"{len(written)} hosts, {len(mx)} MX hosts, {len({s for a in ips.values() for s in a})} addresses")


if __name__ == "__main__":
    main()

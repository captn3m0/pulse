"""Resolve each host's effective CAA the way a CA does, into results/<host>/caa.json.

RFC 8659: check CAA at the name; if it is a CNAME, follow the target's tree; otherwise climb to
the parent. This is CNAME-aware, so an alias into shared hosting is not credited with its
registrar parent's CAA. Needs dig; runs as a scheduled job and commits the result.
"""
import json
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from pathlib import Path

root = Path(__file__).resolve().parent.parent
dns = sys.argv[1] if len(sys.argv) > 1 else "1.1.1.1"
valid = re.compile(r"^\d+\s+(issue|issuewild|iodef)\b", re.I)


def dig(rrtype, name):
    try:
        return subprocess.run(["dig", "+short", "+time=3", "+tries=2", f"@{dns}", rrtype, name + "."],
                              capture_output=True, text=True, timeout=15).stdout
    except Exception:
        return ""


@lru_cache(maxsize=None)
def caa_rr(name):
    return tuple(sorted({ln for ln in dig("CAA", name).splitlines() if valid.match(ln)}))


@lru_cache(maxsize=None)
def cname_of(name):
    for ln in dig("CNAME", name).splitlines():
        return ln.rstrip(".")
    return ""


def resolve(name, depth=0):
    if depth > 12:
        return (), None
    recs = caa_rr(name)
    if recs:
        return recs, name
    target = cname_of(name)
    if target:
        return resolve(target, depth + 1)
    parent = name.split(".", 1)[1] if "." in name else ""
    if parent and "." in parent:
        return resolve(parent, depth + 1)
    return (), None


def work(host):
    recs, src = resolve(host)
    return host, (list(recs), src)


hosts = [ln.split("\t")[0] for ln in (root / "domains/hosts.tsv").read_text().splitlines()[1:]]
out = {}
with ThreadPoolExecutor(max_workers=24) as ex:
    for host, (recs, src) in ex.map(work, hosts):
        if recs:
            out[host] = {"caa": recs, "from": src}
res = root / "results"
for host, v in out.items():
    f = res.joinpath(*reversed(host.split("."))) / "caa.json"
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(json.dumps(v, indent=2, sort_keys=True) + "\n")
for f in res.rglob("caa.json"):
    if ".".join(reversed(f.parent.relative_to(res).parts)) not in out:
        f.unlink()
print(f"{len(out)} hosts with effective CAA, of {len(hosts)}", file=sys.stderr)

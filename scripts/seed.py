"""Build domains/hosts.tsv (host, name, group) from domains.csv and groups.tsv."""
import csv
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

root = Path(__file__).resolve().parent.parent
rules = []
for line in (root / "domains/groups.tsv").read_text().splitlines():
    if line and not line.startswith("#"):
        kind, pattern, group = line.split("\t")
        rules.append((kind, re.compile(pattern, re.I), group))


def group_for(host, name):
    for kind, pattern, group in rules:
        if pattern.search(host if kind == "host" else name):
            return group
    return "Other"


# A single growing seed list; the first row for a host wins on duplicates.
hosts = {}
with open(root / "domains/domains.csv", newline="") as f:
    for row in csv.DictReader(f):
        url = row["URL"].strip()
        if "://" not in url:
            url = "https://" + url
        host = (urlsplit(url).hostname or "").lower().rstrip(".")
        if not host or host == "igod.gov.in" or not re.fullmatch(r"[a-z0-9.-]+", host):
            continue
        name = " ".join((row.get("Title") or "").split())
        hosts.setdefault(host, (name, group_for(host, name)))

with open(root / "domains/hosts.tsv", "w") as out:
    out.write("host\tname\tgroup\n")
    for host in sorted(hosts):
        name, group = hosts[host]
        out.write(f"{host}\t{name.replace(chr(9), ' ')}\t{group}\n")
print(f"{len(hosts)} hosts", file=sys.stderr)

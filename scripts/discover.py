"""Grow domains.csv from Subject Alternative Names in scanned certs.

Every cert we scan is served by a host already in the gov seed, so its SANs are the same
organisation's sibling domains. Authoritative Indian names (.gov.in, .nic.in, academic, .org.in)
are always kept; generic gTLDs (.com/.org/.net/.in) are kept only when the same cert also carries
a .gov.in/.nic.in/.mil.in name, which marks the organisation as government. CDN/hosting SANs and
auto-generated bucket names (e.g. S3WaaS hashes) are dropped.
"""
import csv
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

root = Path(__file__).resolve().parent.parent
GOV = (".gov.in", ".nic.in", ".mil.in")
INDIAN = GOV + (".ac.in", ".edu.in", ".res.in", ".org.in", ".co.in", ".net.in", ".gen.in", ".ind.in")
ADJACENT = (".com", ".org", ".net", ".in")  # kept only on a government-anchored cert

# Hosting/CDN zones that a shared cert may list but that are not the organisation's own sites.
INFRA = ("cloudflare.com", "cloudflaressl.com", "akamai.net", "akamaiedge.net", "akamaihd.net",
         "amazonaws.com", "cloudfront.net", "azureedge.net", "azurefd.net", "trafficmanager.net",
         "fastly.net", "fastlylb.net", "googleusercontent.com", "gstatic.com", "appspot.com",
         "herokuapp.com", "netlify.app", "vercel.app", "github.io", "wordpress.com", "sucuri.net",
         "incapdns.net", "impervadns.net", "jsdelivr.net", "cdn77.org", "edgekey.net", "edgesuite.net", "dreamcaredevelopers.com")


def host_of(url):
    if "://" not in url:
        url = "https://" + url
    return (urlsplit(url).hostname or "").lower().rstrip(".")


def infra(d):
    return any(d == s or d.endswith("." + s) for s in INFRA)


def junk(d):
    labels = d.split(".")
    if labels[0] in ("cpanel", "autodiscover", "autoconfig", "cpcalendars", "cpcontacts", "webdisk"):
        return True  # cPanel/hosting control-panel auto-subdomains, not real sites
    if "internal" in labels or "test" in labels:
        return True
    for lbl in labels:
        if re.fullmatch(r"s3[0-9a-f]{20,}", lbl):      # S3WaaS bucket hash
            return True
        if re.fullmatch(r"[0-9a-f]{16,}", lbl):         # bare hex hash
            return True
        if len(lbl) >= 25 and re.fullmatch(r"[a-z0-9]+", lbl):  # long random label
            return True
    return False


have = set()
with open(root / "domains/domains.csv", newline="") as f:
    for row in csv.DictReader(f):
        have.add(host_of(row["URL"]))

found = set()
for cert in (root / "results").rglob("tls-cert.json"):
    sans = set()
    for t in json.loads(cert.read_text()):
        if t["id"].startswith("cert_subjectAltName"):
            for name in t["finding"].split():
                d = name.strip().lower().lstrip("*.").rstrip(".")
                if re.fullmatch(r"[a-z0-9.-]+", d) and "." in d:
                    sans.add(d)
    gov_anchored = any(d.endswith(GOV) for d in sans)
    for d in sans:
        if infra(d) or junk(d):
            continue
        if d.endswith(INDIAN) or (gov_anchored and d.endswith(ADJACENT)):
            found.add(d)

new = sorted(found - have)
if new:
    with open(root / "domains/domains.csv", "a", newline="") as o:
        w = csv.writer(o)
        for d in new:
            w.writerow(["", "https://" + d])
print(f"{len(new)} new domains discovered from SANs and appended", file=sys.stderr)

"""Aggregate certificate-chain provenance for the /meta/ca page: issuer org, intermediates, roots."""
import json
import re
from collections import Counter
from html import escape
from pathlib import Path

_keys = Path(__file__).resolve().parent.parent / "domains/ca-keys.json"
CA_KEYS = json.loads(_keys.read_text()) if _keys.exists() else {}

# A few servers send an incomplete chain that stops at a known intermediate; map those to the real root.
ROOT_NORM = {
    "Root YR": "ISRG Root X1", "Root YE": "ISRG Root X2",
    "GoDaddy TLS Root CA - R1": "Go Daddy Root Certificate Authority - G2",
    "GlobalSign GCC R46 DV TLS CA 2025": "GlobalSign Root R46",
}

# Collapse CA-organisation spellings to one label.
ORG_NORM = {
    "DigiCert Inc": "DigiCert", "DigiCert, Inc.": "DigiCert",
    "GlobalSign nv-sa": "GlobalSign", "GoDaddy.com": "GoDaddy",
    "eMudhra Technologies Limited": "eMudhra", "Sectigo Limited": "Sectigo",
    "Entrust Limited": "Entrust", "SSL Corporation": "SSL.com", "ZeroSSL GmbH": "ZeroSSL",
}

# Root CA key algorithm, by common name.
ROOT_ALGO = {
    "ISRG Root X1": ("RSA", "4096"), "ISRG Root X2": ("ECDSA", "P-384"),
    "USERTrust RSA Certification Authority": ("RSA", "4096"),
    "USERTrust ECC Certification Authority": ("ECDSA", "P-384"),
    "DigiCert Global Root G2": ("RSA", "2048"), "DigiCert Global Root CA": ("RSA", "2048"),
    "DigiCert TLS RSA4096 Root G5": ("RSA", "4096"), "DigiCert TLS ECC P384 Root G5": ("ECDSA", "P-384"),
    "Go Daddy Root Certificate Authority - G2": ("RSA", "2048"),
    "Starfield Services Root Certificate Authority - G2": ("RSA", "2048"),
    "Starfield Root Certificate Authority - G2": ("RSA", "2048"),
    "Sectigo Public Server Authentication Root R46": ("RSA", "4096"),
    "Sectigo Public Server Authentication Root E46": ("ECDSA", "P-384"),
    "AAA Certificate Services": ("RSA", "2048"), "SecureTrust CA": ("RSA", "2048"),
    "GlobalSign Root CA": ("RSA", "2048"), "GlobalSign": ("RSA", "2048"),
    "GlobalSign Root R46": ("RSA", "4096"), "GlobalSign Root E46": ("ECDSA", "P-384"),
    "emSign Root CA - G1": ("RSA", "2048"), "emSign Root TLS CA - G1": ("RSA", "2048"),
    "emSign ECC Root CA - G3": ("ECDSA", "P-384"),
    "SSL.com TLS RSA Root CA 2022": ("RSA", "4096"), "SSL.com TLS ECC Root CA 2022": ("ECDSA", "P-384"),
    "Entrust Root Certification Authority": ("RSA", "2048"),
    "Entrust Root Certification Authority - G2": ("RSA", "2048"),
    "AddTrust External CA Root": ("RSA", "2048"), "Amazon Root CA 1": ("RSA", "2048"),
    "GTS Root R1": ("RSA", "4096"), "GTS Root R4": ("ECDSA", "P-384"),
}


def status(root):
    """Chrome Root Program standing, for the roots that are changing."""
    if "emSign" in root:
        return ("distrust", "eMudhra emSign — distrust in progress")
    if "Entrust" in root:
        return ("distrust", "Entrust — distrusted for certs issued after Nov 2024")
    if "AddTrust" in root:
        return ("legacy", "AddTrust — expired legacy root")
    if re.search(r"\.(in|com|org|net|gov|edu|aero)$", root) or "FIXME" in root:
        return ("untrusted", "self-signed or unparsed")
    return ("ok", "trusted")


def ca_algo(cn):
    return CA_KEYS.get(cn, {}).get("algo", "?")


def root_algo(root):
    a = ROOT_ALGO.get(root)
    return f"{a[0]} {a[1]}" if a else "?"


def chain_p256_cas(raw):
    """CA certs (intermediate or served root) in this host's chain that use an ECDSA P-256 key."""
    chain = {}
    for t in raw["testssl"]:
        m = re.match(r"intermediate_cert_chain <#(\d+)>", t["id"])
        if m:
            chain[int(m.group(1))] = t["finding"].split(" <-- ")
    if not chain:
        return []
    order = [chain[i] for i in sorted(chain)]
    hits = []
    for parts in order:
        cn = parts[0].strip()
        info = CA_KEYS.get(cn)
        if info and info["ca"] and "P-256" in info["algo"]:
            hits.append(cn)
    root = ROOT_NORM.get(order[-1][1].strip(), order[-1][1].strip())
    if "P-256" in root_algo(root):
        hits.append(root)
    return hits


def _issuer(ts):
    ca = first = None
    for t in ts:
        if t["id"].startswith("cert_caIssuers") and ca is None:
            ca = t["finding"]
        if t["id"].startswith("intermediate_cert_chain <#1>") and first is None:
            first = t["finding"].split(" <-- ")[0].strip()
    return ca, first


def _org(ca_finding):
    m = re.search(r"\(([^)]*?)\s+from\s+[^)]*\)", ca_finding or "")
    o = m.group(1).strip() if m else "(unknown)"
    return ORG_NORM.get(o, o)


def analyze(raws):
    roots, inters, orgs, edges = Counter(), Counter(), Counter(), Counter()
    hosts_by_root = {}
    scanned = 0
    for raw in raws.values():
        ts = raw["testssl"]
        chain = {}
        for t in ts:
            if t["id"].startswith("intermediate_cert_chain <#"):
                i = int(re.search(r"<#(\d+)>", t["id"]).group(1))
                p = t["finding"].split(" <-- ")
                if len(p) == 2:
                    chain[i] = (p[0].strip(), p[1].strip())
        ca, first = _issuer(ts)
        if not chain:
            if ca and "FIXME" not in ca:  # issuer known but no chain sent
                issuer = re.sub(r"\s*\([^)]*\)\s*$", "", ca).strip()
                root = ROOT_NORM.get(issuer, issuer)
            else:
                continue
        else:
            order = [chain[i] for i in sorted(chain)]
            issuer = first or order[0][0]
            root = order[-1][1]
            if root == issuer and len(order) == 1:  # leaf issued straight from a root
                pass
            for child, parent in order:
                if child != order[-1][1]:
                    inters[child] += 1
            root = ROOT_NORM.get(root, root)
        if "FIXME" in root or "FIXME" in issuer:
            continue
        scanned += 1
        o = _org(ca)
        roots[root] += 1
        orgs[o] += 1
        edges[(o, root)] += 1
        hosts_by_root.setdefault(root, []).append(raw["host"])
    return {"roots": roots, "inters": inters, "orgs": orgs, "edges": edges,
            "scanned": scanned, "hosts_by_root": hosts_by_root}


PALETTE = ["#4e79a7", "#f28e2b", "#59a14f", "#e15759", "#b07aa1",
           "#76b7b2", "#edc948", "#ff9da7", "#9c755f", "#bab0ac"]


def sankey_svg(edges, top_left=8, top_right=10, h=640, w=820):
    left_tot, right_tot = Counter(), Counter()
    for (l, r), c in edges.items():
        left_tot[l] += c
        right_tot[r] += c

    def fold(totals, keep):
        top = [k for k, _ in totals.most_common(keep)]
        return top, (set(totals) - set(top))

    lkeep, lother = fold(left_tot, top_left)
    rkeep, rother = fold(right_tot, top_right)
    e = Counter()
    for (l, r), c in edges.items():
        e[("Other" if l in lother else l, "Other roots" if r in rother else r)] += c
    lt, rt = Counter(), Counter()
    for (l, r), c in e.items():
        lt[l] += c
        rt[r] += c
    left = [k for k, _ in lt.most_common()]
    right = [k for k, _ in rt.most_common()]
    total = sum(lt.values()) or 1
    pad, nodew = 18, 14
    scale = (h - pad * (max(len(left), len(right)) - 1)) / total
    colour = {n: PALETTE[i % len(PALETTE)] for i, n in enumerate(left)}

    def ys(names, tot):
        y, out = 0.0, {}
        for n in names:
            out[n] = (y, tot[n] * scale)
            y += tot[n] * scale + pad
        return out
    ly, ry = ys(left, lt), ys(right, rt)
    loff = {n: ly[n][0] for n in left}
    roff = {n: ry[n][0] for n in right}
    parts = [f'<svg viewBox="0 0 {w} {h}" class="sankey" role="img" aria-label="Certificate chains by issuer and root">']
    for (l, r), c in sorted(e.items(), key=lambda kv: -kv[1]):
        tw = c * scale
        y0, y1 = loff[l] + tw / 2, roff[r] + tw / 2
        loff[l] += tw
        roff[r] += tw
        x0, x1 = nodew, w - nodew
        parts.append(f'<path d="M{x0},{y0} C{(x0+x1)/2},{y0} {(x0+x1)/2},{y1} {x1},{y1}" '
                     f'stroke="{colour[l]}" stroke-width="{max(tw,0.7):.2f}" fill="none" opacity="0.35">'
                     f'<title>{escape(l)} → {escape(r)}: {c}</title></path>')
    for n in left:
        y, hh = ly[n]
        parts.append(f'<rect x="0" y="{y:.1f}" width="{nodew}" height="{max(hh,1):.1f}" fill="{colour[n]}"><title>{escape(n)}: {lt[n]}</title></rect>'
                     f'<text x="{nodew+5}" y="{y+hh/2:.1f}" dy="0.35em" class="snode">{escape(n)} ({lt[n]})</text>')
    for n in right:
        y, hh = ry[n]
        parts.append(f'<rect x="{w-nodew}" y="{y:.1f}" width="{nodew}" height="{max(hh,1):.1f}" fill="var(--pico-muted-border-color)"><title>{escape(n)}: {rt[n]}</title></rect>'
                     f'<text x="{w-nodew-5}" y="{y+hh/2:.1f}" dy="0.35em" text-anchor="end" class="snode">{escape(n)} ({rt[n]})</text>')
    parts.append("</svg>")
    return "".join(parts)

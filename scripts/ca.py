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
    "Google Trust Services LLC": "Google Trust Services", "Google Trust Services": "Google Trust Services",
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


def ca_org(cn):
    o = CA_KEYS.get(cn, {}).get("org", "")
    return ORG_NORM.get(o, o)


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
            org = ca_org(cn)
            hits.append(f"{cn} ({org})" if org else cn)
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


def issuer_org(raw):
    """The organisation that issued the leaf certificate, for comparison against CAA."""
    return _org(_caissuer(raw["testssl"]))


def _chain(raw):
    chain = {}
    for t in raw["testssl"]:
        if t["id"].startswith("intermediate_cert_chain <#"):
            i = int(re.search(r"<#(\d+)>", t["id"]).group(1))
            p = t["finding"].split(" <-- ")
            if len(p) == 2:
                chain[i] = (p[0].strip(), p[1].strip())
    return [chain[i] for i in sorted(chain)]


def _caissuer(ts):
    for t in ts:
        if t["id"].startswith("cert_caIssuers"):
            return t["finding"]
    return None


def _is_ca(cn):
    info = CA_KEYS.get(cn)
    return info["ca"] if info else True  # unknown CA cert (missing PEM): assume CA


def analyze(raws):
    # Pass 1: global child -> parent map from every chain, so broken chains (missing an
    # intermediate or the root) still resolve through what other hosts served.
    parent, selfsigned = Counter(), set()
    for raw in raws.values():
        for child, par in _chain(raw):
            selfsigned.add(child) if child == par else parent.update([(child, par)])
    pmap = {}
    for (child, par), _ in parent.most_common():
        pmap.setdefault(child, par)

    def norm(x):
        return ROOT_NORM.get(x, x)

    def path(issuer):
        """CA path from the leaf's issuer up to a trust anchor; [issuer, ..., root]."""
        issuer = norm(issuer)
        out, seen, cur = [issuer], {issuer}, issuer
        while cur not in ROOT_ALGO and cur not in selfsigned and cur in pmap:
            nxt = norm(pmap[cur])
            if nxt in seen:
                break
            out.append(nxt)
            seen.add(nxt)
            cur = nxt
        return out

    roots, inters, orgs = Counter(), Counter(), Counter()
    e_oi, e_ir, e_ro, iparent, hosts_by_root, paths = Counter(), Counter(), Counter(), {}, {}, {}
    scanned = 0
    for raw in raws.values():
        ca = _caissuer(raw["testssl"])
        order = _chain(raw)
        if ca and "FIXME" not in ca:
            issuer = re.sub(r"\s*\([^)]*\)\s*$", "", ca).strip()
        else:  # no caIssuers: first CA node in the served chain (skips a leaf served at #1)
            issuer = next((n for e in order for n in e if _is_ca(n)), order[0][1] if order else None)
        if not issuer or "FIXME" in issuer:
            continue
        p = path(issuer)
        root = p[-1]
        if root not in ROOT_ALGO:  # not a CCADB-known trust anchor: self-signed/untrusted, skip
            continue
        scanned += 1
        o = _org(ca)
        roots[root] += 1
        orgs[o] += 1
        e_oi[(o, p[0])] += 1
        e_ir[(p[0], root)] += 1
        e_ro[(root, o)] += 1
        hosts_by_root.setdefault(root, []).append(raw["host"])
        paths[raw["host"]] = p
        for cn in p[:-1]:
            if _is_ca(cn):
                inters[cn] += 1
                iparent.setdefault(cn, norm(pmap.get(cn, "")))

    def dominant(edges, key_i, val_i):
        best = {}
        for pair, c in edges.items():
            k, v = pair[key_i], pair[val_i]
            if c > best.get(k, (None, -1))[1]:
                best[k] = (v, c)
        return {k: v for k, (v, _) in best.items()}

    int_org = dominant(e_oi, 1, 0)   # intermediate -> its organisation
    root_org = dominant(e_ro, 0, 1)  # root -> its organisation
    return {"roots": roots, "inters": inters, "orgs": orgs, "iparent": iparent,
            "e_oi": e_oi, "e_ir": e_ir, "e_ro": e_ro, "int_org": int_org, "root_org": root_org,
            "scanned": scanned, "hosts_by_root": hosts_by_root, "paths": paths}


PALETTE = ["#4e79a7", "#f28e2b", "#59a14f", "#e15759", "#b07aa1",
           "#76b7b2", "#edc948", "#ff9da7", "#9c755f", "#bab0ac"]


def _fold(edges, left_keep, right_keep, left_other, right_other):
    lt, rt = Counter(), Counter()
    for (l, r), c in edges.items():
        lt[l] += c
        rt[r] += c
    lkeep = {k for k, _ in lt.most_common(left_keep)}
    rkeep = {k for k, _ in rt.most_common(right_keep)}
    out = Counter()
    for (l, r), c in edges.items():
        out[(l if l in lkeep else left_other, r if r in rkeep else right_other)] += c
    return out


def sankey_svg(e_ir, e_ro, int_org, root_org, h=760, w=900):
    """Three layers, following the chain upward: issuing intermediate -> root CA -> CA organisation."""
    e_ir = _fold(e_ir, 14, 99, "Other intermediates", "")
    e_ro = _fold(e_ro, 99, 9, "", "Other orgs")
    mids, roots, orgs = Counter(), Counter(), Counter()
    for (m, r), c in e_ir.items():
        mids[m] += c
        roots[r] += c
    for (r, o), c in e_ro.items():
        orgs[o] += c
    L1 = [k for k, _ in mids.most_common()]
    L2 = [k for k, _ in roots.most_common()]
    L3 = [k for k, _ in orgs.most_common()]
    pal = {o: PALETTE[i % len(PALETTE)] for i, o in enumerate(L3)}

    def org_of(node, kind):
        if kind == "org":
            return node
        src = int_org if kind == "int" else root_org
        return src.get(node, "Other orgs")

    def col(node, kind):
        return pal.get(org_of(node, kind), "#bab0ac")
    total = max(sum(mids.values()), sum(orgs.values())) or 1
    pad, nodew = 10, 12
    scale = (h - pad * (max(len(L1), len(L2), len(L3)) - 1)) / total

    def ys(names, tot):
        y, out = 0.0, {}
        for n in names:
            out[n] = [y, tot[n] * scale]
            y += tot[n] * scale + pad
        return out
    y1, y2, y3 = ys(L1, mids), ys(L2, roots), ys(L3, orgs)
    y2in = ys(L2, roots)
    x1, x2, x3 = nodew, w / 2, w - nodew
    parts = [f'<svg viewBox="0 -16 {w} {h+16}" class="sankey" role="img" aria-label="Certificate chains: intermediate, root, organisation">']

    def ribbon(xa, xb, ya, yb, tw, c):
        parts.append(f'<path d="M{xa},{ya} C{(xa+xb)/2},{ya} {(xa+xb)/2},{yb} {xb},{yb}" '
                     f'stroke="{c}" stroke-width="{max(tw,0.6):.2f}" fill="none" opacity="0.3"/>')
    for (m, r), c in sorted(e_ir.items(), key=lambda kv: -kv[1]):
        tw = c * scale
        ribbon(x1 + nodew / 2, x2 - nodew / 2, y1[m][0] + tw / 2, y2[r][0] + tw / 2, tw, col(m, "int"))
        y1[m][0] += tw
        y2[r][0] += tw
    for (r, o), c in sorted(e_ro.items(), key=lambda kv: -kv[1]):
        tw = c * scale
        ribbon(x2 + nodew / 2, x3 - nodew / 2, y2in[r][0] + tw / 2, y3[o][0] + tw / 2, tw, pal.get(o, "#bab0ac"))
        y2in[r][0] += tw
        y3[o][0] += tw

    def nodes(names, totals, x, kind, anchor):
        yy = ys(names, totals)
        for n in names:
            y, hh = yy[n]
            parts.append(f'<rect x="{x - nodew/2:.1f}" y="{y:.1f}" width="{nodew}" height="{max(hh,1):.1f}" fill="{col(n, kind)}"><title>{escape(n)}: {totals[n]}</title></rect>')
            tx = x + nodew / 2 + 4 if anchor == "start" else (x - nodew / 2 - 4 if anchor == "end" else x)
            ta = f' text-anchor="{anchor}"'
            parts.append(f'<text x="{tx:.1f}" y="{y - 2:.1f}"{ta} class="snode">{escape(n)} ({totals[n]})</text>')
    nodes(L1, mids, x1, "int", "start")
    nodes(L2, roots, x2, "root", "middle")
    nodes(L3, orgs, x3, "org", "end")
    parts.append("</svg>")
    return "".join(parts)

"""Render static, crawlable HTML into public/ from results/ and domains/hosts.tsv (stdlib only)."""
import json
import os
import re
import shutil
import sys
from collections import Counter, defaultdict
from html import escape
from pathlib import Path

import ca as camod
import geo
from checks import CATEGORIES, CHECKS, NA, PASS, evaluate, served_tls, verdict

root = Path(__file__).resolve().parent.parent
out = root / "public"
base = os.environ.get("URL", "https://pulse.example.invalid").rstrip("/")
repo = "https://github.com/captn3m0/pulse"

sys.path.insert(0, str(root / "vendor" / "hstspreload"))
try:
    from hstspreload import in_hsts_preload
except Exception:
    def in_hsts_preload(host):
        return False

_caaf = root / "domains" / "caa.json"
CAA_TREE = json.loads(_caaf.read_text()) if _caaf.exists() else {}
_bkf = root / "domains" / "badkeys.json"
BADKEYS = json.loads(_bkf.read_text()) if _bkf.exists() else {}


def effective_caa(host, leaf):
    # caa-tree.py resolves this CNAME-aware; fall back to the host's own record if it hasn't run.
    e = CAA_TREE.get(host)
    if e:
        return e["caa"], ("self" if e["from"] == host else e["from"])
    return (leaf, "self") if leaf else ([], None)


def slug(s):
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")


def finding(r, prefix):
    return [t["finding"] for t in r["testssl"] if t["id"] == prefix or t["id"].startswith(prefix + " ")]


def ok(h):
    return bool(h) and (h["https"]["status"] > 0 or h["http"]["status"] > 0)


def summarise(r, meta):
    pqc = r.get("pqc") or {}
    kems = " ".join(finding(r, "FS_KEMs"))
    dmarc = (r["email"]["dmarc"] or [""])[0]
    m = re.search(r"\bp=([a-z]+)", dmarc, re.I)
    chain = finding(r, "intermediate_cert_chain") + finding(r, "cert_caIssuers")
    vers = [("TLS1_3", "TLS 1.3"), ("TLS1_2", "TLS 1.2"), ("TLS1_1", "TLS 1.1"),
            ("TLS1", "TLS 1.0"), ("SSLv3", "SSLv3"), ("SSLv2", "SSLv2")]
    offered = [lbl for fid, lbl in vers if any(f.startswith("offered") for f in finding(r, fid))]
    emseen = []
    for c in chain:
        subj = c.split(" <-- ")[0].strip()
        if "emSign" in subj and subj not in emseen:
            emseen.append(subj)
    is_root = lambda x: bool(re.search(r"emSign (?:ECC )?Root CA - [A-Z]\d", x))
    emsign_chain = [x for x in emseen if not is_root(x)] + [x for x in emseen if is_root(x)]
    bk = BADKEYS.get(r["host"], {})
    bk_all = sorted(list(bk.get("tls", [])) + list(bk.get("dnssec", []))
                    + [c for cs in bk.get("dkim", {}).values() for c in cs])
    hsts_secs = [int(m.group(1)) for f in finding(r, "HSTS_time")
                 for m in [re.search(r"=(\d+) seconds", f)] if m]
    leaf_caa = [c for c in (r["dns"]["caa"] or []) if re.match(r"\s*\d+\s+(issue|issuewild|iodef)\b", c, re.I)]
    caa_recs, caa_from = effective_caa(r["host"], leaf_caa)
    caa_list = sorted({m.group(1).lower().split(";")[0] or ";" for c in caa_recs
                       for m in [re.search(r'\bissue\w*\s+"?([^"\s]+)', c, re.I)] if m})
    return {
        "h": r["host"], "n": meta.get("n", ""), "g": meta.get("g", "Other"),
        "v4": ok(r["http"]["v4"]), "v6": ok(r["http"]["v6"]), "aaaa": bool(r["dns"]["aaaa"]),
        "https": served_tls(r),  # serves TLS per testssl, independent of curl and cert validity
        "tls13": any(f.startswith("offered") for f in finding(r, "TLS1_3")),
        "tls10": any(f.startswith("offered") for f in finding(r, "TLS1")),
        "tls_max": next((lbl for fid, lbl in vers if any(f.startswith("offered") for f in finding(r, fid))), ""),
        "kems": kems,
        "hsts_age": max(hsts_secs) // 86400 if hsts_secs else 0,
        "caa_list": caa_list,
        "pqc": bool(pqc.get("X25519MLKEM768")) or "MLKEM" in kems,
        "pqc_pref": bool(pqc.get("hrr_to_hybrid")) or "MLKEM" in (pqc.get("browser_offer") or ""),
        "pq_groups": [g for g in ("X25519MLKEM768", "SecP256r1MLKEM768") if pqc.get(g)],
        "pq_hrr": bool(pqc.get("hrr_to_hybrid")), "pq_browser": pqc.get("browser_offer") or "",
        "kyber_draft": "Kyber" in kems,
        "emsign": sorted({x for c in chain for x in re.findall(r"emSign (?:ECC )?Root CA - [A-Z]\d", c)}),
        "emsign_chain": emsign_chain, "tls_offered": offered,
        "badkeys": bk_all, "badkeys_detail": bk, "dkim_n": len(r["email"]["dkim"]),
        "hsts": any(f[:1].isdigit() for f in finding(r, "HSTS_time")),
        "hsts_preload": any("IS marked for preloading" in f for f in finding(r, "HSTS_preload")),
        "hsts_sub": any("includes subdomains" in f for f in finding(r, "HSTS_subdomains")),
        "preloaded": in_hsts_preload(r["host"]),
        "dnssec": r["dns"]["dnssec"], "caa": bool(caa_recs), "caa_from": caa_from,
        "mx": bool(r["email"]["mx"]), "spf": bool(r["email"]["spf"]),
        "dmarc": m.group(1).lower() if m else ("none" if dmarc else ""),
        "mta_sts": bool(r["email"]["mta_sts"]),
        "dkim_weak": [d["selector"] for d in r["email"]["dkim"] if d["type"] == "rsa" and (d["bits"] or 4096) < 2048],
        "p256_cas": camod.chain_p256_cas(r),
        "ca_org": camod.issuer_org(r),
    }


def rel(host):
    return "/".join(reversed(host.split(".")))


def load(d):
    rd = lambda n: json.loads((d / n).read_text())
    host = ".".join(reversed(d.relative_to(root / "results").parts))
    return {"host": host, "dns": rd("dns.json"), "http": rd("http.json"), "pqc": rd("pqc.json"), "email": rd("email.json"),
            "testssl": sorted((t for f in sorted(d.glob("tls-*.json")) for t in json.loads(f.read_text())), key=lambda t: t["id"])}


def page(path, title, desc, body, jsonld=None):
    url = f"{base}/{path}"
    ld = f'<script type="application/ld+json">{json.dumps(jsonld)}</script>' if jsonld else ""
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)}</title>
<meta name="description" content="{escape(desc)}">
<link rel="canonical" href="{url}">
<meta property="og:title" content="{escape(title)}">
<meta property="og:description" content="{escape(desc)}">
<meta property="og:url" content="{url}">
<meta name="color-scheme" content="light dark">
<link rel="stylesheet" href="/blades.min.css">
<link rel="stylesheet" href="/style.css">
<script src="/theme.js"></script>
<script src="/filter.js" defer></script>
{ld}
</head>
<body>
<header class="container"><nav>
<ul><li><a href="/" class="home"><strong>Pulse</strong></a></li><li>security of Indian government websites</li></ul>
<ul><li><button id="theme" type="button" class="outline secondary" hidden>Theme: auto</button></li></ul>
</nav></header>
<main class="container">
{body}
</main>
<footer class="container"><p><small>Scanned from Bengaluru with <a href="https://testssl.sh/">testssl.sh</a> and OpenSSL.
Raw data on <a href="{repo}">GitHub</a>. <a href="/about/">About</a> · <a href="/meta/ca/">CA chains</a> · <a href="/meta/caa/">CAA</a> · <a href="/meta/badkeys/">Bad keys</a> · <a href="/meta/geofencing/">Geofencing</a> · <a href="/corrections/">Report a correction</a>.</small></p></footer>
</body>
</html>
"""
    html = html.replace("<table", '<div class="overflow-auto"><table class="striped"').replace("</table>", "</table></div>")
    dest = out / path / "index.html" if path else out / "index.html"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(html)
    return url


def pct(n, d):
    return f"{round(100 * n / d)}%" if d else "–"


def stats(rows):
    live = [r for r in rows if r["v4"] or r["v6"]]
    d = len(live)
    return {
        "sites": len(rows), "live": d,
        "https": pct(sum(r["https"] for r in live), d), "tls13": pct(sum(r["tls13"] for r in live), d),
        "pqc": pct(sum(r["pqc"] for r in live), d), "v6": pct(sum(r["v6"] for r in live), d),
        "emsign": sum(bool(r["emsign"]) for r in rows), "dmarc": pct(sum(r["dmarc"] == "reject" for r in rows), len(rows)),
        **{cat: pct(sum(r["verdict"][cat] == PASS for r in live), sum(r["verdict"][cat] != NA for r in live)) for cat in CATEGORIES},
    }


STAT_HEAD = "<th>Sites</th><th>Reachable</th>" + "".join(f"<th>{c}</th>" for c in CATEGORIES)


def stat_cells(s):
    return "".join(f"<td>{s[k]}</td>" for k in ("sites", "live", *CATEGORIES))


def meter(label, n, d, good=True):
    return (f'<article class="metric"><header>{escape(label)}</header><p class="big">{pct(n, d)}</p>'
            f'<progress value="{n}" max="{d or 1}" class="{"" if good else "bad"}"></progress>'
            f'<small>{n} of {d}</small></article>')


def group_summary(rows):
    live = [r for r in rows if r["v4"] or r["v6"]]
    tls = [r for r in live if r["checks"]["tls13"] != NA]
    cards = [meter(f"Pass {c}", sum(r["verdict"][c] == PASS for r in live if r["verdict"][c] != NA),
                   sum(r["verdict"][c] != NA for r in live)) for c in CATEGORIES]
    cards += [meter("Post-quantum", sum(r["pqc"] for r in tls), len(tls)),
              meter("Loads over IPv6", sum(r["v6"] for r in live), len(live)),
              meter("HSTS 6 months+", sum(r["checks"]["hsts"] == "pass" for r in tls), len(tls)),
              meter("DNSSEC", sum(r["dnssec"] for r in live), len(live))]
    return f'<div class="grid metrics">{"".join(cards)}</div>'


# One ✅/❌ cell per category; absent cells cost nothing, so extra signals live in one cell.
def vbadge(st, cat):
    sym = {"pass": "✅", "fail": "❌"}.get(st, "·")
    return f'<td class="{st.replace("/", "")}" title="{escape(cat)}: {escape(st)}">{sym}</td>'


def signals(r):
    out = []
    if r["pqc"]:
        out.append(("🔐", "Post-quantum key exchange (X25519MLKEM768)"))
    if r["v6"]:
        out.append(("🌐", "Answers over IPv6"))
    if r["hsts_preload"]:
        out.append(("📌", "HSTS preload directive"))
    elif r["checks"]["hsts"] == "pass":
        out.append(("🔒", "HSTS, 6 months or more"))
    if r["emsign"]:
        out.append(("⚠️", "Chains to eMudhra emSign root (" + ", ".join(r["emsign"]) + "), being distrusted"))
    if r["dkim_weak"]:
        out.append(("🔑", "Weak RSA DKIM key, under 2048 bits"))
    if r["badkeys"]:
        out.append(("☣️", "Key flagged by badkeys: " + ", ".join(r["badkeys"])))
    return " ".join(f'<span title="{escape(t)}">{e}</span>' for e, t in out)


def ext_link(host):
    h = escape(host)
    return (f'<a class="ext" href="https://{h}/" target="_blank" rel="noopener noreferrer" '
            f'aria-label="Open {h} in a new tab" title="Open {h} over HTTPS in a new tab"></a>')


def site_cell(r):
    name = f'<br><small>{escape(r["n"])}</small>' if r["n"] else ""
    return f'<td><a href="/h/{r["h"]}/">{escape(r["h"])}</a>{ext_link(r["h"])}{name}</td>'


def host_row(r):
    return (f'<tr>{site_cell(r)}'
            + "".join(vbadge(r["verdict"][c], c) for c in CATEGORIES)
            + f'<td class="signals">{signals(r)}</td></tr>')


HOST_HEAD = "<tr><th>Site</th>" + "".join(f"<th>{c}</th>" for c in CATEGORIES) + "<th>Signals</th></tr>"


def subset(rows, which):
    if which == "live":
        return [r for r in rows if r["v4"] or r["v6"]]
    if which == "tls":
        return [r for r in rows if r["checks"]["tls13"] != NA]
    if which == "aaaa":
        return [r for r in rows if r["aaaa"]]
    if which == "v4aaaa":
        return [r for r in rows if r["v4"] and r["aaaa"]]
    if which == "dkim":
        return [r for r in rows if r["checks"]["dkim"] != NA]
    if which == "mail":
        return [r for r in rows if r["checks"]["spf"] != NA]
    if which.startswith("cat:"):
        return [r for r in rows if r["verdict"][which[4:]] != NA]
    return rows


# CAA identity domains each CA operator issues under (brands included), to match a domain's CAA.
ORG_CAA = {
    "Let's Encrypt": {"letsencrypt.org"},
    "DigiCert": {"digicert.com", "geotrust.com", "thawte.com", "rapidssl.com", "digicert.ne.jp"},
    "Sectigo": {"sectigo.com", "comodoca.com", "trust-provider.com", "usertrust.com"},
    "GlobalSign": {"globalsign.com"}, "GoDaddy": {"godaddy.com", "starfieldtech.com"},
    "Entrust": {"entrust.net", "affirmtrust.com"}, "SSL.com": {"ssl.com"},
    "Google Trust Services": {"pki.goog", "google.com"},
    "Amazon": {"amazon.com", "amazontrust.com", "amazonaws.com", "awstrust.com"},
    "eMudhra": {"emsign.com", "emudhra.com"}, "ZeroSSL": {"zerossl.com", "sectigo.com"},
}


def caa_violation(r):
    # The live cert's CA is not among the CAs the domain's CAA record authorizes.
    if not r["https"] or not r["caa_list"]:
        return False
    authorized = {c for c in r["caa_list"] if c != ";"}
    if not authorized:
        return True  # CAA says no CA may issue, yet a certificate is served
    issuer = ORG_CAA.get(r["ca_org"])
    return issuer is not None and issuer.isdisjoint(authorized)


# Each view is one clickable home-page card and one /check/<slug>/ page listing its members.
# good=True cards celebrate adopters; good=False cards collect the sites with a problem.
# fields: slug, label, note (verb phrase), good, universe subset, member predicate.
VIEWS = [
    ("pqc", "Post-quantum key exchange", "offer X25519MLKEM768", True, "tls", lambda r: r["pqc"]),
    ("prefers-pqc", "Prefer post-quantum", "pick the hybrid group first", True, "tls", lambda r: r["pqc_pref"]),
    ("no-tls13", "No TLS 1.3", "do not offer TLS 1.3", False, "tls", lambda r: not r["tls13"]),
    ("legacy-tls", "Legacy TLS offered", "offer SSL, TLS 1.0 or TLS 1.1", False, "tls", lambda r: r["checks"]["legacy"] == "fail"),
    ("cert-problems", "Certificate problems", "serve an expired, untrusted or mismatched certificate", False, "tls", lambda r: r["checks"]["cert"] == "fail"),
    ("broken-ciphers", "Broken cipher suites", "offer NULL, export, DES or RC4 ciphers", False, "tls", lambda r: r["checks"]["ciphers"] == "fail"),
    ("emsign", "eMudhra emSign roots", "chain to an emSign G1 or G3 root", False, "tls", lambda r: bool(r["emsign"])),
    ("no-hsts", "No HSTS", "miss HSTS or set it under 6 months", False, "tls", lambda r: r["checks"]["hsts"] == "fail"),
    ("hsts", "HSTS enabled", "set HSTS to 6 months or more", True, "tls", lambda r: r["checks"]["hsts"] == "pass"),
    ("hsts-preload", "HSTS preload", "send HSTS with the preload directive", True, "tls", lambda r: r["hsts_preload"]),
    ("ipv6", "Loads over IPv6", "answer over IPv6", True, "live", lambda r: r["v6"]),
    ("broken-ipv6", "Broken IPv6", "answer on IPv4 and have an AAAA record but fail over IPv6", False, "v4aaaa", lambda r: not r["v6"]),
    ("dnssec", "DNSSEC", "sign their DNS with DNSSEC", True, "live", lambda r: r["dnssec"]),
    ("caa", "CAA record", "are covered by a CAA record, their own or a parent's", True, "live", lambda r: r["caa"]),
    ("caa-mismatch", "CAA mismatch", "serve a certificate from a CA their CAA record does not authorize", False, "tls", caa_violation),
    ("no-spf", "No SPF", "publish no SPF record", False, "mail", lambda r: not r["spf"]),
    ("dmarc-weak", "DMARC not enforced", "have no DMARC p=reject policy", False, "mail", lambda r: r["dmarc"] != "reject"),
    ("weak-dkim", "Weak DKIM keys", "use an RSA DKIM key under 2048 bits", False, "dkim", lambda r: bool(r["dkim_weak"])),
    ("p256-root", "ECDSA P-256 CA in chain", "chain through a CA key on ECDSA P-256, which Chrome stops trusting on 15 Mar 2027", False, "tls", lambda r: bool(r["p256_cas"])),
]


def card(v, rows):
    slug_, label, note, good, universe, member = v
    u = subset(rows, universe)
    n = sum(1 for r in u if member(r))
    return (f'<a class="metric-link" href="/check/{slug_}/"><article class="metric">'
            f'<header>{escape(label)}</header><p class="big">{n}</p>'
            f'<progress value="{n}" max="{len(u) or 1}" class="{"" if good else "bad"}"></progress>'
            f'<small>{pct(n, len(u))} of {len(u)} {escape(note)}</small></article></a>')


def card_grid(rows):
    return f'<div class="grid metrics">{"".join(card(v, rows) for v in VIEWS)}</div>'


def scanned(r):
    # TLS-serving sites with a bad cert or odd cipher fail curl but were still scanned.
    return r["v4"] or r["v6"] or r["https"]


def unreachable_section(unreach):
    if not unreach:
        return ""
    links = ", ".join(f'<a href="/h/{r["h"]}/">{escape(r["h"])}</a>' for r in unreach)
    return (f'<section class="unreachable"><h2>{len(unreach)} unreachable, not scanned</h2>'
            f'<p><small>These did not answer on IPv4 or IPv6, so there is nothing to scan.</small></p>'
            f'<p class="hostlist">{links}</p></section>')


def host_table(members):
    reach = [r for r in members if scanned(r)]
    unreach = [r for r in members if not scanned(r)]
    return (f'<input type="search" data-filter="hosts" placeholder="Filter by domain or title">'
            f'<table id="hosts"><thead>{HOST_HEAD}</thead><tbody>'
            + ("".join(host_row(r) for r in reach) or '<tr><td colspan="99">No reachable sites.</td></tr>')
            + "</tbody></table>" + unreachable_section(unreach))


LBL_OF = {cid: lbl for cid, lbl, _, _ in CHECKS}


def _detail(check):
    return lambda r: escape(r["detail"].get(check, "")) or "—"


def _hsts(r):
    return f'{r["hsts_age"]} days' + (" · preload" if r["hsts_preload"] else "") if r["hsts_age"] else "—"


def _pq_pref(r):
    g = r["pq_browser"] or ", ".join(r["pq_groups"]) or "the hybrid group"
    if r["pq_hrr"]:
        return escape(f"forces a HelloRetryRequest to {g}")
    if r["pq_browser"]:
        return escape(f"negotiates {g} when a browser offers it")
    return escape(f"offers {g}")


# Public suffixes present in our data; the registrable domain is one label below one of these.
PUBLIC_SUFFIXES = {
    "in", "gov.in", "nic.in", "ac.in", "co.in", "org.in", "res.in", "edu.in",
    "net.in", "mil.in", "gen.in", "firm.in", "ind.in",
    "com", "org", "net", "edu", "info", "aero", "ac", "pk", "xn--h2brj9c",
}


def registrable(host):
    labels = host.split(".")
    for i in range(len(labels)):
        if ".".join(labels[i:]) in PUBLIC_SUFFIXES:
            return ".".join(labels[max(i - 1, 0):])
    return host


def submittable(r):
    # hstspreload.org accepts only whole registered domains that meet the static requirements:
    # directive, 1y max-age, includeSubDomains, HTTP->HTTPS redirect and a valid cert.
    return (r["hsts_preload"] and not r["preloaded"] and r["h"] == registrable(r["h"])
            and r["hsts_age"] >= 365 and r["hsts_sub"]
            and r["checks"].get("redirect") == PASS and r["checks"].get("cert") == PASS and r["https"])


def _preload_reasons(r):
    reasons = []
    reg = registrable(r["h"])
    if r["h"] != reg:
        reasons.append(f"subdomain; preload {reg} instead")
    if not r["https"]:
        reasons.append("no HTTPS")
    if r["checks"].get("cert") != PASS:
        reasons.append("certificate not valid")
    if r["hsts_age"] < 365:
        reasons.append("max-age under 1 year")
    if not r["hsts_sub"]:
        reasons.append("no includeSubDomains")
    if r["checks"].get("redirect") != PASS:
        reasons.append("no HTTP→HTTPS redirect")
    return reasons


def _preload_status(r):
    if r["preloaded"]:
        head = "✅ on the Chrome preload list"
    elif submittable(r):
        head = (f'🟢 <a href="https://hstspreload.org/?domain={escape(r["h"])}#submission-form" '
                f'rel="noopener">submittable to hstspreload.org</a>')
    else:
        head = "❌ not eligible: " + escape(", ".join(_preload_reasons(r)) or "unknown")
    sub = f'max-age {r["hsts_age"]} days · includeSubDomains {"yes" if r["hsts_sub"] else "no"}'
    return f'<div>{head}</div><div><small>{escape(sub)}</small></div>'


def _preload_rank(r):
    return (0 if r["preloaded"] else 1 if submittable(r) else 2, r["h"])


def _caa(r):
    cas = ", ".join("none" if c == ";" else c for c in r["caa_list"]) or "any CA"
    via = f" (via {r['caa_from']})" if r.get("caa_from") and r["caa_from"] != "self" else ""
    return escape(cas + via)


# slug -> (column header, cell(r)->html). Views with no entry, or whose column
# would read the same on every row, list Site only.
DETAIL = {
    "pqc": ("Hybrid group", lambda r: escape(", ".join(r["pq_groups"])) or "—"),
    "prefers-pqc": ("How it prefers PQ", _pq_pref),
    "no-tls13": ("Versions offered", lambda r: escape(", ".join(r["tls_offered"])) or "—"),
    "emsign": ("emSign chain (intermediate ← root)", lambda r: escape(" ← ".join(r["emsign_chain"])) or "—"),
    "legacy-tls": ("Legacy offered", _detail("legacy")),
    "cert-problems": ("Problem", _detail("cert")),
    "broken-ciphers": ("Broken ciphers", _detail("ciphers")),
    "no-hsts": ("HSTS", _detail("hsts")),
    "hsts": ("max-age", _hsts),
    "hsts-preload": ("Preload status", _preload_status),
    "caa": ("Allowed CAs", _caa),
    "caa-mismatch": ("CAA vs issuer", lambda r: escape(
        f"authorizes {', '.join(c for c in r['caa_list'] if c != ';') or 'no CA'}; issued by {r['ca_org']}")),
    "dmarc-weak": ("DMARC", lambda r: escape("p=" + r["dmarc"] if r["dmarc"] else "no DMARC record")),
    "weak-dkim": ("Weak selectors", lambda r: escape(", ".join(r["dkim_weak"])) or "—"),
    "p256-root": ("P-256 CA", lambda r: escape(", ".join(r["p256_cas"])) or "—"),
}

# Per-view row order; the rest sort by host. Preload sorts on-list and submittable first.
VIEW_SORT = {"hsts-preload": _preload_rank,
             "prefers-pqc": lambda r: (not r["pq_hrr"], r["h"])}


def focus_row(r, cell):
    return f'<tr>{site_cell(r)}{("<td>" + cell(r) + "</td>") if cell else ""}</tr>'


def focus_table(members, header, cell):
    reach = [r for r in members if scanned(r)]
    unreach = [r for r in members if not scanned(r)]
    head = "<tr><th>Site</th>" + (f"<th>{escape(header)}</th>" if header else "") + "</tr>"
    return (f'<input type="search" data-filter="hosts" placeholder="Filter by domain or title">'
            f'<table id="hosts"><thead>{head}</thead><tbody>'
            + ("".join(focus_row(r, cell) for r in reach) or '<tr><td colspan="99">No reachable sites.</td></tr>')
            + "</tbody></table>" + unreachable_section(unreach))


def check_page(v, rows):
    slug_, label, note, good, universe, member = v
    u = subset(rows, universe)
    members = sorted((r for r in u if member(r)), key=VIEW_SORT.get(slug_, lambda r: r["h"]))
    header, cell = DETAIL.get(slug_, (None, None))
    body = (f"<h1>{escape(label)}</h1>"
            f"<p>{len(members)} of {len(u)} sites {escape(note)} ({pct(len(members), len(u))}).</p>"
            + focus_table(members, header, cell))
    return page(f"check/{slug_}", f"{label} · Pulse", f"Indian government sites that {note}.", body)


def about_page():
    checks = "".join(f"<tr><td>{escape(c)}</td><td>{escape(l)}</td><td><small>{escape(y)}</small></td></tr>" for _, l, c, y in CHECKS)
    body = f"""<h1>About Pulse</h1>
<p>Every site gets a <a href="https://testssl.sh/">testssl.sh</a> scan (protocols, certificates, cipher lists,
key exchange, headers) and four OpenSSL probes: X25519MLKEM768 only, SecP256r1MLKEM768 only, a browser-like offer,
and a hybrid offer carrying only an X25519 key share (a hybrid result there means the server prefers post-quantum and
forced a HelloRetryRequest). "Loads over IPv6" means an HTTP response over IPv6, not just an AAAA record. emSign G1 and
G3 roots are flagged from the served chain. DKIM is checked on common selectors only. Scans run daily from Bengaluru.</p>
<h2>Checks</h2>
<p>Every check passes or fails; there is no score. A site passes a category only if every applicable check in it passes.
Checks that do not apply, such as MTA-STS for a domain without MX, are skipped. Unreachable sites are not rated.</p>
<table><thead><tr><th>Category</th><th>Check</th><th>Why it matters</th></tr></thead><tbody>{checks}</tbody></table>"""
    return page("about", "About · Pulse", "How Pulse scans Indian government websites and what each check means.", body)


def corrections_page():
    body = """<h1>Report a correction</h1>
<p>Wrong group, a site that is not a government site, or a missing site? Let me know.</p>
<form name="corrections" method="POST" data-netlify="true" netlify-honeypot="website" action="/thanks.html">
<p hidden><label>Leave empty <input name="website"></label></p>
<label>Host <input name="host" required></label>
<label>What is wrong <textarea name="message" required></textarea></label>
<button type="submit">Send</button>
</form>"""
    return page("corrections", "Report a correction · Pulse", "Report a wrong group or missing Indian government website.", body)


def ca_page(raws):
    d = camod.analyze(raws)
    roots, inters = d["roots"], d["inters"]
    algo = Counter()
    for r, c in roots.items():
        a = camod.root_algo(r)
        algo["ECDSA" if a.startswith("ECDSA") else "RSA" if a.startswith("RSA") else "other"] += c

    def rootrow(r, c):
        st, txt = camod.status(r)
        return (f'<tr><td>{escape(r)}</td><td>{c}</td><td>{escape(camod.root_algo(r))}</td>'
                f'<td class="{st}">{escape(txt)}</td></tr>')
    rootrows = "".join(rootrow(r, c) for r, c in roots.most_common())
    iparent = d["iparent"]
    interrows = "".join(f'<tr><td>{escape(i)}</td><td>{c}</td><td>{escape(camod.ca_algo(i))}</td>'
                        f'<td>{escape(iparent.get(i) or "–")}</td></tr>'
                        for i, c in inters.most_common())
    p256 = sum(1 for raw in raws.values() if camod.chain_p256_cas(raw))
    tot = sum(roots.values()) or 1
    body = f"""<h1>Certificate authority chains</h1>
<p>Where the {d['scanned']} trusted certificates chain upward: the signing intermediate, then the root CA in
the Chrome Root Store, then the CA organisation that operates it. Tracking the
<a href="https://blog.google/security/keeping-https-connections-safe-in-chrome/">Chrome Root Program</a>:
concentration, key algorithms and roots being distrusted. Broken chains (a missing intermediate or root)
are resolved from what other servers send; self-signed and untrusted certificates are left out — they
appear under <a href="/check/cert-problems/">certificate problems</a> instead.</p>
{camod.sankey_svg(d['e_ir'], d['e_ro'], d['int_org'], d['root_org'])}
<p>Of {tot} chains, {pct(algo['RSA'], tot)} reach an RSA root and {pct(algo['ECDSA'], tot)} an ECDSA root.
<a href="/check/p256-root/">{p256} sites chain through an ECDSA P-256 CA</a>, which Chrome stops trusting on 15 March 2027.</p>
<h2>Root CAs ({len(roots)})</h2>
<input type="search" data-filter="roots" placeholder="Filter roots">
<table id="roots"><thead><tr><th>Root CA</th><th>Sites</th><th>Key</th><th>Chrome status</th></tr></thead><tbody>{rootrows}</tbody></table>
<h2>Intermediate CAs ({len(inters)})</h2>
<input type="search" data-filter="inters" placeholder="Filter intermediates">
<table id="inters"><thead><tr><th>Intermediate CA</th><th>Sites</th><th>Key</th><th>Signed by</th></tr></thead><tbody>{interrows}</tbody></table>"""
    return page("meta/ca", "Certificate authority chains · Pulse",
                "Where Indian government certificates chain: issuing CAs, intermediates, root CAs and their key algorithms.", body)


CAA_ORG = {
    "letsencrypt.org": "Let's Encrypt", "digicert.com": "DigiCert", "sectigo.com": "Sectigo",
    "comodoca.com": "Sectigo", "globalsign.com": "GlobalSign", "godaddy.com": "GoDaddy",
    "starfieldtech.com": "Starfield", "pki.goog": "Google Trust Services", "google.com": "Google Trust Services",
    "amazon.com": "Amazon", "amazontrust.com": "Amazon", "amazonaws.com": "Amazon", "awstrust.com": "Amazon",
    "entrust.net": "Entrust", "ssl.com": "SSL.com", "actalis.it": "Actalis", "certum.pl": "Certum",
    "buypass.com": "Buypass", "zerossl.com": "ZeroSSL", "emsign.com": "eMudhra emSign", "emudhra.com": "eMudhra",
    "quovadisglobal.com": "DigiCert",
}


def caa_page(rows):
    with_caa = [r for r in rows if r["caa_list"]]
    inherited = sum(1 for r in with_caa if r["caa_from"] and r["caa_from"] != "self")
    single = sum(1 for r in with_caa if len(r["caa_list"]) == 1)
    cnt = Counter(c for r in with_caa for c in r["caa_list"])
    n = len(with_caa) or 1

    def crow(dom, c):
        label = "No CA — issuance blocked" if dom == ";" else (
            f'{escape(dom)} <small>({escape(CAA_ORG[dom])})</small>' if dom in CAA_ORG else escape(dom))
        return (f'<tr><td>{label}</td><td>{c}</td>'
                f'<td><progress value="{c}" max="{n}"></progress> {pct(c, n)}</td></tr>')
    body = f"""<h1>Authorized certificate authorities</h1>
<p>{len(with_caa)} of {len(rows)} sites are covered by a <abbr title="Certification Authority Authorization">CAA</abbr>
record naming which CAs may issue certificates for them; {inherited} inherit it from a parent domain and
{single} name a single CA. <a href="/check/caa/">Which sites are covered →</a></p>
<input type="search" data-filter="caa" placeholder="Filter certificate authorities">
<table id="caa"><thead><tr><th>Authorized CA</th><th>Sites</th><th>Share</th></tr></thead>
<tbody>{"".join(crow(d, c) for d, c in cnt.most_common())}</tbody></table>"""
    return page("meta/caa", "Authorized certificate authorities · Pulse",
                "Which certificate authorities Indian government sites authorize to issue, from their CAA records.", body)


def badkeys_page(rows):
    flagged = sorted((r for r in rows if r["badkeys"]), key=lambda r: r["h"])
    tls_n = sum(1 for r in rows if r["https"])
    dkim_n = sum(r["dkim_n"] for r in rows)
    dnssec_n = sum(1 for r in rows if r["dnssec"])

    def frow(r):
        d = r["badkeys_detail"]
        parts = (["leaf cert: " + ", ".join(d["tls"])] if d.get("tls") else []) + \
                [f"DKIM {sel}: " + ", ".join(cs) for sel, cs in sorted(d.get("dkim", {}).items())] + \
                (["DNSKEY: " + ", ".join(d["dnssec"])] if d.get("dnssec") else [])
        return f'<tr>{site_cell(r)}<td>{escape("; ".join(parts))}</td></tr>'
    table = (f'<input type="search" data-filter="hosts" placeholder="Filter by domain or title">'
             f'<table id="hosts"><thead><tr><th>Site</th><th>Flagged key</th></tr></thead>'
             f'<tbody>{"".join(frow(r) for r in flagged)}</tbody></table>') if flagged else \
            "<p>No weak or compromised keys found.</p>"
    body = (f"<h1>Weak and compromised keys</h1>"
            f"<p>Every served TLS leaf key ({tls_n}), published DKIM key ({dkim_n}) and DNSKEY from a "
            f"DNSSEC-signed zone ({dnssec_n}) is rechecked daily with "
            f'<a href="https://badkeys.info/">badkeys</a>: ROCA (CVE-2017-15361), Debian OpenSSL weak keys '
            f"(CVE-2008-0166), Fermat and close-prime factoring, small factors, and a blocklist of "
            f"known-compromised keys.</p>"
            f"<p>{len(flagged)} of these sites serve a flagged key.</p>" + table)
    return page("meta/badkeys", "Weak and compromised keys · Pulse",
                "Indian government TLS and DKIM keys checked against the badkeys database.", body)


def kv(rows):
    return "<dl>" + "".join(f"<dt>{escape(k)}</dt><dd>{v}</dd>" for k, v in rows) + "</dl>"


def checklist(c, v):
    out = []
    for cat in CATEGORIES + ["Info"]:
        rows = "".join(f'<tr><td class="{c[k][0].replace("/", "")}">{c[k][0]}</td><td>{escape(label)}'
                       f'{"<br><small>" + escape(c[k][1]) + "</small>" if c[k][1] else ""}</td><td><small>{escape(why)}</small></td></tr>'
                       for k, label, kc, why in CHECKS if kc == cat)
        head = f'{cat} <span class="{v[cat].replace("/", "")}">{v[cat]}</span>' if cat in v else "For information"
        out.append(f'<h3>{head}</h3><table><thead><tr><th>Result</th><th>Check</th><th>Why it matters</th></tr></thead><tbody>{rows}</tbody></table>')
    return "".join(out)


def pem(one_line):
    body = re.sub(r"-----(BEGIN|END) CERTIFICATE-----|\s", "", one_line)
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(body[i:i + 64] for i in range(0, len(body), 64)) + "\n-----END CERTIFICATE-----"


def crtsh(fp):
    fp = re.sub(r"[^0-9A-Fa-f]", "", fp)
    return f'<a href="https://crt.sh/?q={fp}" rel="nofollow">{fp[:16]}… on crt.sh</a>' if fp else "–"


def certs(raw):
    by = {t["id"]: t["finding"] for t in raw["testssl"]}
    tags = sorted({m.group(0) for i in by for m in [re.search(r"<hostCert#\d+>", i)] if m}) or [""]
    out = []
    for n, tag in enumerate(tags, 1):
        g = lambda k: by.get(f"{k} {tag}".strip(), "")
        leaf = kv([("Names", escape(g("cert_subjectAltName")) or "–"), ("Issuer", escape(g("cert_caIssuers")) or "–"),
                   ("Valid", f'{escape(g("cert_notBefore"))} to {escape(g("cert_notAfter"))}'),
                   ("Key", escape(g("cert_keySize")) or "–"), ("Signature", escape(g("cert_signatureAlgorithm")) or "–"),
                   ("Trust", escape(g("cert_chain_of_trust")) or "–"), ("SHA-256", crtsh(g("cert_fingerprintSHA256")))])
        inter = []
        i = 1
        while (f"intermediate_cert <#{i}> {tag}".strip()) in by:
            k = lambda name: by.get(f"{name} <#{i}> {tag}".strip(), "")
            inter.append(f'<li>{escape(k("intermediate_cert_chain"))} · expires {escape(k("intermediate_cert_notAfter"))} · '
                         f'{crtsh(k("intermediate_cert_fingerprintSHA256"))}'
                         f'<details><summary>PEM</summary><pre>{escape(pem(k("intermediate_cert")))}</pre></details></li>')
            i += 1
        title = escape(g("cert_commonName")) or f"Certificate {n}"
        out.append(f'<article><header><strong>{title}</strong></header>{leaf}'
                   f'<details><summary>PEM</summary><pre>{escape(pem(g("cert")))}</pre></details>'
                   + (f"<p>Intermediates sent by the server:</p><ol>{''.join(inter)}</ol>" if inter else "") + "</article>")
    return "".join(out) if by.get(f"cert {tags[0]}".strip()) else "<p>No certificate data.</p>"


def host_page(raw, s, c):
    h = s["h"]

    def http(f):
        x = raw["http"][f]
        if not x:
            return "no address"
        return " · ".join(f'{sch}: {x[sch]["status"] or "failed (curl " + str(x[sch]["curl_exit"]) + ")"}'
                          + (f' → {escape(x[sch]["redirect"])}' if x[sch]["redirect"] else "") for sch in ("https", "http"))
    pqc = raw.get("pqc") or {}
    em = raw["email"]
    dkim = ", ".join(f'{d["selector"]} ({d["type"]}{" " + str(d["bits"]) if d["bits"] else ""})' for d in em["dkim"]) or "none found"
    findings = "".join(f'<tr><td>{escape(t["id"])}</td><td>{escape(t["severity"])}</td><td>'
                       + ('<a href="#certificates">PEM, see Certificates</a>' if re.match(r"(cert|intermediate_cert) <", t["id"]) else escape(t["finding"]))
                       + "</td></tr>" for t in raw["testssl"])
    body = f"""<h1>{escape(h)}{ext_link(h)}</h1>
<p>{escape(s["n"]) + " · " if s["n"] else ""}<a href="/g/{slug(s["g"])}/">{escape(s["g"])}</a></p>
<p class="verdict">{" ".join(f'<span class="tag {s["verdict"][cat].replace("/", "")}">{cat}: {s["verdict"][cat]}</span>' for cat in CATEGORIES)}</p>
<h2>Checks</h2>
{checklist(c, s["verdict"])}
<h2>Reachability</h2>
{kv([("IPv4", escape(", ".join(raw["dns"]["a"])) or "none"), ("IPv6", escape(", ".join(raw["dns"]["aaaa"])) or "none"),
     ("Over IPv4", http("v4")), ("Over IPv6", http("v6")), ("DNSSEC", "yes" if raw["dns"]["dnssec"] else "no"),
     ("CAA", escape(" ".join(raw["dns"]["caa"])) or "none")])}
<h2>TLS and post-quantum key exchange</h2>
{kv([("TLS 1.3", "yes" if s["tls13"] else "no"), ("TLS 1.0", "offered" if s["tls10"] else "no"),
     ("X25519MLKEM768", "yes" if pqc.get("X25519MLKEM768") else "no"),
     ("SecP256r1MLKEM768", "yes" if pqc.get("SecP256r1MLKEM768") else "no"),
     ("Group chosen for a browser-like offer", escape(pqc.get("browser_offer") or "–")),
     ("Retries to hybrid when only an X25519 share is sent", "yes" if pqc.get("hrr_to_hybrid") else "no"),
     ("KEMs (testssl)", escape(" ".join(finding(raw, "FS_KEMs"))) or "none"),
     ("Legacy or weak ciphers offered", escape(", ".join(t["id"][len("cipherlist_"):] for t in raw["testssl"]
         if t["id"].startswith("cipherlist_") and t["severity"] not in ("OK", "INFO"))) or "none"),
     ("emSign root", escape(", ".join(s["emsign"])) or "no")])}
<h2 id="certificates">Certificates</h2>
{certs(raw)}
<h2>Email</h2>
{kv([("Domain", escape(em["domain"])), ("MX", escape(", ".join(em["mx"])) or "none"), ("SPF", escape(" ".join(em["spf"])) or "none"),
     ("DMARC", escape(" ".join(em["dmarc"])) or "none"), ("MTA-STS", "yes" if em["mta_sts"] else "no"),
     ("TLS-RPT", "yes" if em["tls_rpt"] else "no"), ("DKIM (common selectors)", escape(dkim))])}
<h2>All testssl.sh findings</h2>
<p><a href="{repo}/tree/master/results/{rel(h)}">Raw JSON</a> ·
<a href="{repo}/commits/master/results/{rel(h)}">History</a></p>
<input type="search" data-filter="findings" placeholder="Filter findings">
<table id="findings"><thead><tr><th>Id</th><th>Severity</th><th>Finding</th></tr></thead><tbody>{findings}</tbody></table>"""
    desc = (", ".join(f'{k} {v}' for k, v in s["verdict"].items()) + f'. TLS 1.3 {"yes" if s["tls13"] else "no"}, post-quantum key exchange {"yes" if s["pqc"] else "no"}, '
            f'IPv6 {"yes" if s["v6"] else "no"}, DMARC {s["dmarc"] or "none"}.')
    return page(f"h/{h}", f"{h} security scan · Pulse", desc, body)


def main():
    shutil.rmtree(out, ignore_errors=True)
    shutil.copytree(root / "site", out)
    meta = {}
    for line in (root / "domains/hosts.tsv").read_text().splitlines()[1:]:
        h, n, g = line.split("\t")
        meta[h] = {"n": n, "g": g}
    raws, rows = {}, []
    for d in sorted(p.parent for p in (root / "results").rglob("dns.json")):
        raw = load(d)
        raws[raw["host"]] = raw
        s = summarise(raw, meta.get(raw["host"], {}))
        c = evaluate(raw, s)
        s["checks"] = {k: v[0] for k, v in c.items()}
        s["detail"] = {k: v[1] for k, v in c.items()}
        s["verdict"] = verdict(c) if (s["v4"] or s["v6"] or s["https"]) else {cat: NA for cat in CATEGORIES}
        raw["checks"] = c
        rows.append(s)
    (out / "data.json").write_text(json.dumps(
        [{k: v for k, v in r.items() if k != "detail"} for r in rows],
        sort_keys=True, separators=(",", ":")))
    by = defaultdict(list)
    for r in rows:
        by[r["g"]].append(r)
    urls = []
    for g, rs in sorted(by.items()):
        glive = sum(1 for r in rs if r["v4"] or r["v6"])
        body = (f"<h1>{escape(g)}</h1><p>{len(rs)} sites, {glive} reachable.</p>"
                + group_summary(rs) + host_table(sorted(rs, key=lambda r: r["h"])))
        urls.append(page(f"g/{slug(g)}", f"{g}: government website security · Pulse",
                         f"TLS 1.3, post-quantum, IPv6 and email security for {len(rs)} {g} websites.", body))
    for r in rows:
        urls.append(host_page(raws[r["h"]], r, raws[r["h"]]["checks"]))
    for v in VIEWS:
        urls.append(check_page(v, rows))
    urls.append(about_page())
    urls.append(corrections_page())
    urls.append(ca_page(raws))
    urls.append(caa_page(rows))
    urls.append(badkeys_page(rows))
    urls.append(geo.geo_page(rows, page, host_table, site_cell))
    total = stats(rows)
    groups = "".join(f'<tr><td><a href="/g/{slug(g)}/">{escape(g)}</a></td>{stat_cells(stats(rs))}</tr>'
                     for g, rs in sorted(by.items(), key=lambda x: -len(x[1])))
    body = f"""<h1>Pulse</h1>
<p>How Indian government websites do on TLS 1.3, post-quantum hybrid key exchange (X25519MLKEM768),
IPv6, eMudhra emSign certificate chains and email authentication. {total["sites"]} sites, {total["live"]} reachable.
Each card opens the list of sites behind it. <a href="/about/">How this works</a>.</p>
{card_grid(rows)}
<h2>By group</h2>
<input type="search" data-filter="groups" placeholder="Filter by group">
<table id="groups"><thead><tr><th>Group</th>{STAT_HEAD}</tr></thead><tbody>{groups}</tbody></table>"""
    dataset = {"@context": "https://schema.org", "@type": "Dataset", "name": "Pulse: Indian government website security",
               "description": "Daily TLS, post-quantum, IPv6 and email security scans of Indian government websites.",
               "url": base + "/", "license": "https://creativecommons.org/publicdomain/zero/1.0/",
               "distribution": [{"@type": "DataDownload", "encodingFormat": "application/json", "contentUrl": base + "/data.json"}]}
    urls.insert(0, page("", "Pulse: security of Indian government websites",
                        "TLS 1.3, post-quantum key exchange, IPv6, emSign certificates and email security for Indian government websites.",
                        body, dataset))
    (out / "sitemap.xml").write_text('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
                                     + "".join(f"<url><loc>{escape(u)}</loc></url>\n" for u in urls) + "</urlset>\n")
    (out / "robots.txt").write_text(f"User-agent: *\nAllow: /\nSitemap: {base}/sitemap.xml\n")
    print(f"{len(urls)} pages")


main()

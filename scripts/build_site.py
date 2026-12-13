"""Render static, crawlable HTML into public/ from results/ and domains/hosts.tsv (stdlib only)."""
import json
from datetime import datetime, timezone
import os
import re
import shutil
import sys
from collections import Counter, defaultdict
from html import escape
from pathlib import Path

import ca as camod
import geo
import mail
import signals as sg
from checks import PASS, cert_days_left, evaluate, human, registrable, served_tls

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
_rdf = root / "domains" / "rdap.json"
RDAP = json.loads(_rdf.read_text()) if _rdf.exists() else {}
_bkf = root / "domains" / "badkeys.json"
BADKEYS = json.loads(_bkf.read_text()) if _bkf.exists() else {}


def effective_caa(host, leaf):
    # caa-tree.py resolves this CNAME-aware; fall back to the host's own record if it hasn't run.
    e = CAA_TREE.get(host)
    if e:
        return e["caa"], ("self" if e["from"] == host else e["from"])
    return (leaf, "self") if leaf else ([], None)


def domain_days(host):
    # Days until the registered domain lapses, from rdap.py; None for gov.in, nic.in and unknowns.
    e = RDAP.get(registrable(host), {}).get("expires")
    if not e:
        return None
    return (datetime.strptime(e, "%Y-%m-%d").replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).days


def slug(s):
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")


def finding(r, prefix):
    return [t["finding"] for t in r["testssl"] if t["id"] == prefix or t["id"].startswith(prefix + " ")]


def ok(h):
    return bool(h) and (h["https"]["status"] > 0 or h["http"]["status"] > 0)


def summarise(r, meta, ca_path=None):
    pqc = r.get("pqc") or {}
    kems = " ".join(finding(r, "FS_KEMs"))
    dmarc = (r["email"]["dmarc"] or [""])[0]
    m = re.search(r"\bp=([a-z]+)", dmarc, re.I)
    vers = [("TLS1_3", "TLS 1.3"), ("TLS1_2", "TLS 1.2"), ("TLS1_1", "TLS 1.1"),
            ("TLS1", "TLS 1.0"), ("SSLv3", "SSLv3"), ("SSLv2", "SSLv2")]
    offered = [lbl for fid, lbl in vers if any(f.startswith("offered") for f in finding(r, fid))]
    # emSign is judged on the resolved issuer path (as on /meta/ca), not on stray certs a server sends.
    emsign_chain = list(ca_path) if ca_path and "emSign" in ca_path[-1] else []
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
        "hsts_age": max(hsts_secs) // 86400 if hsts_secs else 0, "hsts_secs": max(hsts_secs, default=0),
        "caa_list": caa_list,
        "pqc": bool(pqc.get("X25519MLKEM768")) or "MLKEM" in kems,
        "pqc_pref": bool(pqc.get("hrr_to_hybrid")) or "MLKEM" in (pqc.get("browser_offer") or ""),
        "pq_groups": [g for g in ("X25519MLKEM768", "SecP256r1MLKEM768") if pqc.get(g)],
        "pq_hrr": bool(pqc.get("hrr_to_hybrid")), "pq_browser": pqc.get("browser_offer") or "",
        "kyber_draft": "Kyber" in kems,
        "emsign": emsign_chain[-1:],
        "emsign_chain": emsign_chain, "tls_offered": offered,
        "badkeys": bk_all, "badkeys_detail": bk, "dkim_n": len(r["email"]["dkim"]),
        "hsts": any(f[:1].isdigit() for f in finding(r, "HSTS_time")),
        "hsts_preload": any("IS marked for preloading" in f for f in finding(r, "HSTS_preload")),
        "hsts_sub": any("includes subdomains" in f for f in finding(r, "HSTS_subdomains")),
        "preloaded": in_hsts_preload(r["host"]),
        "dnssec": r["dns"]["dnssec"], "caa": bool(caa_recs), "caa_from": caa_from,
        "mx": any("." in m for m in r["email"]["mx"]), "spf": bool(r["email"]["spf"]),
        "dmarc": m.group(1).lower() if m else ("none" if dmarc else ""),
        "mta_sts": bool(r["email"]["mta_sts"]),
        "dkim_weak": [d["selector"] for d in r["email"]["dkim"] if d["type"] == "rsa" and (d["bits"] or 4096) < 2048],
        "p256_cas": camod.chain_p256_cas(r), "cert_days": cert_days_left(r),
        "domain_days": domain_days(r["host"]),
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
Raw data on <a href="{repo}">GitHub</a>. <a href="/about/">About</a> · <a href="/meta/ca/">CA chains</a> · <a href="/meta/caa/">CAA</a> · <a href="/meta/badkeys/">Bad keys</a> · <a href="/meta/mail/">Mail</a> · <a href="/meta/geofencing/">Geofencing</a> · <a href="/corrections/">Report a correction</a>.</small></p></footer>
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


def card(sig, rows, link=True):
    u = [r for r in rows if sg.applies(sig, r)]
    n = sum(1 for r in u if sig.member(r))
    inner = (f'<article class="metric"><header>{escape(sig.label)}</header><p class="big">{n}</p>'
             f'<progress value="{n}" max="{len(u) or 1}" class="{"good" if sig.good else "bad"}"></progress>'
             f'<small>{pct(n, len(u))} of {len(u)} {escape(sig.note)}</small></article>')
    return f'<a class="metric-link" href="{sg.href(sig)}">{inner}</a>' if link else inner


def card_grids(rows, link=True):
    out = ""
    for head, sigs in (("Good signals", sg.GOOD), ("Problems", sg.BAD)):
        # A problem nobody here has is noise; good signals stay even at zero, to show the gap.
        cards = "".join(card(s, rows, link) for s in sigs
                        if s.card and (s.good or any(sg.applies(s, r) and s.member(r) for r in rows)))
        out += f'<h2>{head}</h2><div class="grid metrics">{cards}</div>'
    return out


def ext_link(host):
    h = escape(host)
    return (f'<a class="ext" href="https://{h}/" target="_blank" rel="noopener noreferrer" '
            f'aria-label="Open {h} in a new tab" title="Open {h} over HTTPS in a new tab"></a>')


def site_cell(r):
    name = f'<br><small>{escape(r["n"])}</small>' if r["n"] else ""
    return f'<td><a href="/h/{r["h"]}/">{escape(r["h"])}</a>{ext_link(r["h"])}{name}</td>'


def subset(rows, which):
    return [r for r in rows if sg.UNIVERSE[which](r)]


def site_item(r):
    name = f' <small>{escape(r["n"])}</small>' if r["n"] else ""
    sigs = sg.badges(r) if scanned(r) else '<span class="sig na">Unreachable</span>'
    return (f'<li><div><a href="/h/{r["h"]}/">{escape(r["h"])}</a>{ext_link(r["h"])}{name}</div>'
            f'<div class="sigs">{sigs}</div></li>')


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


def host_list(members):
    reach = [r for r in members if scanned(r)]
    unreach = [r for r in members if not scanned(r)]
    return (f'<input type="search" data-filter="hosts" placeholder="Filter by domain or title">'
            f'<ul class="sites" id="hosts">' + ("".join(site_item(r) for r in reach) or "<li>No reachable sites.</li>")
            + "</ul>" + unreachable_section(unreach))


def _detail(check):
    return lambda r: escape(r["detail"].get(check, "")) or "—"


def _hsts(r):
    s = r["hsts_secs"]
    return f'max-age={s} ({human(s)})' + (" · preload" if r["hsts_preload"] else "") if s else "—"


def _pq_pref(r):
    g = r["pq_browser"] or ", ".join(r["pq_groups"]) or "the hybrid group"
    if r["pq_hrr"]:
        return escape(f"forces a HelloRetryRequest to {g}")
    if r["pq_browser"]:
        return escape(f"negotiates {g} when a browser offers it")
    return escape(f"offers {g}")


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
    "emsign": ("Chain (issuer ← root)", lambda r: escape(" ← ".join(r["emsign_chain"])) or "—"),
    "legacy-tls": ("Legacy offered", _detail("legacy")),
    "cert-problems": ("Problem", _detail("cert")),
    "broken-ciphers": ("Broken ciphers", _detail("ciphers")),
    "hsts": ("max-age", _hsts),
    "tls13": ("Versions offered", lambda r: escape(", ".join(r["tls_offered"])) or "—"),
    "hsts-preload": ("Preload status", _preload_status),
    "caa": ("Allowed CAs", _caa),
    "caa-mismatch": ("CAA vs issuer", lambda r: escape(
        f"authorizes {', '.join(c for c in r['caa_list'] if c != ';') or 'no CA'}; issued by {r['ca_org']}")),
    "dmarc-weak": ("DMARC", lambda r: escape("p=" + r["dmarc"] if r["dmarc"] else "no DMARC record")),
    "bad-spf": ("Problem", _detail("spf")),
    "domain-expiring": ("Registration", lambda r: escape(
        f'{registrable(r["h"])} ' + (("expires today" if not r["domain_days"] else f'expires in {r["domain_days"]} days') if r["domain_days"] >= 0
                                     else f'expired {-r["domain_days"]} days ago')
        + f' ({RDAP[registrable(r["h"])]["expires"]}, {RDAP[registrable(r["h"])]["registrar"] or "registrar unknown"})')),
    "cert-expiring": ("Expires", lambda r: f'in {r["cert_days"]} days' if r["cert_days"] else "today"),
    "geofenced": ("Unreachable from", lambda r: escape(", ".join(r["geo_blocked"]))),
    "weak-dkim": ("Weak selectors", lambda r: escape(", ".join(r["dkim_weak"])) or "—"),
    "p256-root": ("P-256 CA", lambda r: escape(", ".join(r["p256_cas"])) or "—"),
}

# Per-view row order; the rest sort by host. Preload sorts on-list and submittable first.
VIEW_SORT = {"domain-expiring": lambda r: (r["domain_days"], r["h"]),
             "cert-expiring": lambda r: (r["cert_days"], r["h"]),
             "hsts-preload": _preload_rank,
             "prefers-pqc": lambda r: (not r["pq_hrr"], r["h"])}


def focus_row(r, cell):
    return f'<tr>{site_cell(r)}{("<td>" + cell(r) + "</td>") if cell else ""}</tr>'


def focus_table(members, header, cell, tid="hosts"):
    reach = [r for r in members if scanned(r)]
    unreach = [r for r in members if not scanned(r)]
    head = "<tr><th>Site</th>" + (f"<th>{escape(header)}</th>" if header else "") + "</tr>"
    return (f'<input type="search" data-filter="{tid}" placeholder="Filter by domain or title">'
            f'<table id="{tid}"><thead>{head}</thead><tbody>'
            + ("".join(focus_row(r, cell) for r in reach) or '<tr><td colspan="99">No reachable sites.</td></tr>')
            + "</tbody></table>" + unreachable_section(unreach))


# Low-adoption views get a second tab for the sites without: slug -> (tab, other tab, anchor, detail).
TABS = {
    "hsts": ("HSTS", "No or short HSTS", "without", ("HSTS header", _detail("hsts"))),
    "tls13": ("TLS 1.3", "No TLS 1.3", "without",
              ("Versions offered", lambda r: escape(", ".join(r["tls_offered"])) or "—")),
    "pqc": ("Post-quantum", "Classical only", "classical",
            ("Highest TLS", lambda r: escape(r["tls_max"]) or "—")),
    "ipv6": ("Loads over IPv6", "IPv4 only", "ipv4-only",
             ("Why not", lambda r: escape(r["detail"].get("ipv6", "")) or "—")),
}


REST_SORT = {"hsts": lambda r: (-r["hsts_secs"], r["h"])}  # short max-ages lead the "without" tab
SUBTIERS = {"pqc": ["prefers-pqc"], "hsts": ["hsts-preload"]}


def check_page(sig, rows):
    u = subset(rows, sig.universe)
    key = VIEW_SORT.get(sig.slug, lambda r: r["h"])
    members = sorted((r for r in u if sig.member(r)), key=key)
    header, cell = DETAIL.get(sig.slug, (None, None))
    intro = f"<p>{len(members)} of {len(u)} sites {escape(sig.note)} ({pct(len(members), len(u))}).</p>"
    if sig.slug in TABS:
        tab, other_tab, anchor, (oh, oc) = TABS[sig.slug]
        rest = sorted((r for r in u if not sig.member(r)), key=REST_SORT.get(sig.slug, lambda r: r["h"]))
        lists = (f'<div class="tabs"><nav><a href="#with">{escape(tab)} ({len(members)})</a>'
                 f'<a href="#{anchor}">{escape(other_tab)} ({len(rest)})</a></nav>'
                 f'<section id="with">{focus_table(members, header, cell)}</section>'
                 f'<section id="{anchor}">{focus_table(rest, oh, oc, "rest")}</section></div>')
    else:
        lists = focus_table(members, header, cell)
    subs = " · ".join(f'<a href="/check/{t}/">{escape(sg.BY_SLUG[t].label)}: '
                      f'{sum(1 for r in u if sg.BY_SLUG[t].member(r))} →</a>' for t in SUBTIERS.get(sig.slug, []))
    intro += f"<p>{subs}</p>" if subs else ""
    body = f"<h1>{escape(sig.label)}</h1><p><small>{escape(sig.why)}</small></p>" + intro + lists
    return page(f"check/{sig.slug}", f"{sig.label} · Pulse", f"Indian government sites that {sig.note}.", body)


def about_page():
    sigs = "".join(f'<tr><td>{"Good" if x.good else "Problem"}</td><td><a href="{sg.href(x)}">{escape(x.label)}</a></td>'
                   f"<td><small>{escape(x.why)}</small></td></tr>" for x in sg.SIGNALS)
    body = f"""<h1>About Pulse</h1>
<p>Every site gets a <a href="https://testssl.sh/">testssl.sh</a> scan (protocols, certificates, cipher lists,
key exchange, headers) and four OpenSSL probes: X25519MLKEM768 only, SecP256r1MLKEM768 only, a browser-like offer,
and a hybrid offer carrying only an X25519 key share (a hybrid result there means the server prefers post-quantum and
forced a HelloRetryRequest). "Loads over IPv6" means an HTTP response over IPv6, not just an AAAA record. emSign G1 and
G3 roots are flagged from the served chain. DKIM is checked on common selectors only. Scans run daily from Bengaluru.</p>
<h2>Signals</h2>
<p>There is no score or grade. Each site shows the good signals it has and the problems it has; a signal is only
counted where it applies, so mail signals skip domains without MX and TLS signals skip sites without HTTPS.</p>
<p>HSTS: browsers honour any max-age above zero, so there is no browser minimum. A max-age under a day lapses
between most visits and is listed with the problems; the <a href="https://hstspreload.org/">preload list</a>
needs a year.</p>
<table><thead><tr><th>Kind</th><th>Signal</th><th>Why it matters</th></tr></thead><tbody>{sigs}</tbody></table>"""
    return page("about", "About · Pulse", "How Pulse scans Indian government websites and what each signal means.", body)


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


def ca_page(raws, d):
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


def signal_table(r):
    rows = []
    for x in sg.SIGNALS:
        if not x.badge or not sg.applies(x, r) or not x.member(r):
            continue  # badge-less tiers (prefers PQC, preload) are part of the PQC and HSTS rows
        cell = DETAIL.get(x.slug, (None, None))[1]
        detail = cell(r) if cell else ""
        rows.append(f'<tr><td>{sg.badge(x, r)}</td><td>{escape(x.label)}'
                    f'{"<br><small>" + detail + "</small>" if detail and detail != "—" else ""}</td>'
                    f"<td><small>{escape(x.why)}</small></td></tr>")
    missing = [x.label for x in sg.GOOD if sg.applies(x, r) and not x.member(r)]
    miss = f"<p><small>Missing: {escape(', '.join(missing))}.</small></p>" if missing else ""
    table = (f'<table><thead><tr><th>Signal</th><th>Detail</th><th>Why it matters</th></tr></thead>'
             f'<tbody>{"".join(rows)}</tbody></table>') if rows else "<p>No signals: not scanned.</p>"
    return table + miss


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


def write_search_index(rows):
    # Home search index: signals once, then [host, title, badges]; a badge is an index, or [index, text] if dynamic.
    idx = {x.slug: i for i, x in enumerate(sg.SIGNALS)}
    sigs = [[sg.href(x), int(x.good), x.why, x.badge if isinstance(x.badge, str) else ""] for x in sg.SIGNALS]
    items = []
    for r in sorted(rows, key=lambda r: r["h"]):
        if scanned(r):
            b = [idx[x.slug] if isinstance(x.badge, str) else [idx[x.slug], sg.badge_parts(x, r)] for x in sg.shown(r)]
        else:
            b = None
        items.append([r["h"], r["n"], b])
    (out / "search.json").write_text(json.dumps({"s": sigs, "r": items}, separators=(",", ":")))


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
<p class="sigs">{"".join(sg.badge(x, s) for x in sg.present(s) if x.badge)}</p>
<h2>Signals</h2>
{signal_table(s)}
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
    desc = (", ".join(sg.badge_text(x, s) for x in sg.present(s) if x.badge) + f'. TLS 1.3 {"yes" if s["tls13"] else "no"}, post-quantum key exchange {"yes" if s["pqc"] else "no"}, '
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
    ca_data = camod.analyze(raws)
    for raw in raws.values():
        s = summarise(raw, meta.get(raw["host"], {}), ca_data["paths"].get(raw["host"]))
        c = evaluate(raw, s)
        s["checks"] = {k: v[0] for k, v in c.items()}
        s["detail"] = {k: v[1] for k, v in c.items()}
        raw["checks"] = c
        rows.append(s)
    blocked = geo.blocked_abroad()
    for r in rows:
        r["geo_blocked"] = blocked.get(r["h"], []) if r["v4"] else []
        r["signals"] = [x.slug for x in sg.present(r)]
    (out / "data.json").write_text(json.dumps(
        [{k: v for k, v in r.items() if k != "detail"} for r in rows],
        sort_keys=True, separators=(",", ":")))
    write_search_index(rows)
    by = defaultdict(list)
    for r in rows:
        by[r["g"]].append(r)
    urls = []
    for g, rs in sorted(by.items()):
        glive = sum(1 for r in rs if r["v4"] or r["v6"])
        body = (f"<h1>{escape(g)}</h1><p>{len(rs)} sites, {glive} reachable.</p>"
                + card_grids(rs, link=False) + "<h2>Sites</h2>" + host_list(sorted(rs, key=lambda r: r["h"])))
        urls.append(page(f"g/{slug(g)}", f"{g}: government website security · Pulse",
                         f"TLS 1.3, post-quantum, IPv6 and email security for {len(rs)} {g} websites.", body))
    for r in rows:
        urls.append(host_page(raws[r["h"]], r, raws[r["h"]]["checks"]))
    for x in sg.SIGNALS:
        if not x.href:
            urls.append(check_page(x, rows))
    urls.append(about_page())
    urls.append(corrections_page())
    urls.append(ca_page(raws, ca_data))
    urls.append(caa_page(rows))
    urls.append(badkeys_page(rows))
    urls.append(mail.mail_page(raws, rows, page, site_cell))
    urls.append(geo.geo_page(rows, page, host_list, site_cell))
    live = sum(1 for r in rows if r["v4"] or r["v6"])
    groups = " · ".join(f'<a href="/g/{slug(g)}/">{escape(g)}</a> <small>{len(rs)}</small>'
                        for g, rs in sorted(by.items(), key=lambda x: -len(x[1])))
    body = f"""<h1>Pulse</h1>
<p>How Indian government websites do on TLS 1.3, post-quantum hybrid key exchange (X25519MLKEM768),
IPv6, eMudhra emSign certificate chains and email authentication. {len(rows)} sites, {live} reachable.
<a href="/about/">How this works</a>.</p>
<input type="search" id="q" placeholder="Search {len(rows)} sites by domain or title" autocomplete="off" aria-controls="results">
<p id="count"><small>Type to search. Each site shows a few good signals and every problem.</small></p>
<ul class="sites" id="results"></ul>
<noscript><p>Search needs JavaScript; browse by group below.</p></noscript>
<script src="/search.js" defer></script>
{card_grids(rows)}
<h2>By group</h2>
<p class="hostlist">{groups}</p>"""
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

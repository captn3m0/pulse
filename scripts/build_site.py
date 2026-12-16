"""Render static, crawlable HTML into public/ from results/, domains/hosts.tsv and text.yml."""
import json
from datetime import datetime, timezone
import os
import re
import shutil
import sys
from collections import Counter, defaultdict
from html import escape
from pathlib import Path

import idna
import ca as camod
import geo
import mail
import registrar
import signals as sg
import software
import where
from text import md, t
from checks import HOLD, LAPSED, PASS, cert_days_left, cert_expiring, evaluate, human, registrable, served_tls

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


def per_name(fname):
    return {".".join(reversed(f.parent.relative_to(root / "results").parts)): json.loads(f.read_text())
            for f in (root / "results").rglob(fname)}


CAA_TREE = per_name("caa.json")
RDAP = per_name("registration.json")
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


DOMAIN_RANK = {"unregistered": 0, "expired": 1, "hold": 2, "soon": 3}


def domain_state(host):
    """unregistered, expired (past date, redemption or pending delete), hold, soon (30 days) or None."""
    e = RDAP.get(registrable(host))
    if not e:
        return None
    if e.get("registered") is False:
        return "unregistered"
    days, status = domain_days(host), set(e.get("status", []))
    if status & LAPSED or (days is not None and days < 0):
        return "expired"
    if status & HOLD:
        return "hold"
    return "soon" if days is not None and days <= 30 else None


def domain_detail(r):
    d = registrable(r["h"])
    e, days, state = RDAP[d], r["domain_days"], r["domain_state"]
    since = f' since {e["lapsed_since"]}' if e.get("lapsed_since") else ""
    if state == "unregistered" and not e.get("last_expires"):
        since = f' (first seen unregistered {e["lapsed_since"]})' if e.get("lapsed_since") else ""
    if state == "unregistered":
        last = ", ".join(x for x in (e.get("last_expires") and f'last expiry {e["last_expires"]}', e.get("last_registrar")) if x)
        return f"{d} is not registered{since}: anyone can buy it" + (f" ({last})" if last else "")
    n = lambda k: f"{k} day" + ("s" if k != 1 else "")
    when = ("expires today" if days == 0 else f"expires in {n(days)}" if days > 0 else f"expired {n(-days)} ago") if days is not None else "no expiry date"
    flags = sorted(set(e.get("status", [])) & (LAPSED | HOLD))
    return f'{d} {when}' + (f', {", ".join(flags)}' if flags else "") + (since if state == "expired" and days is not None and days >= 0 else "") + f' ({e.get("expires", "?")}, {e.get("registrar") or "registrar unknown"})'


def slug(s):
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")


def finding(r, prefix):
    return [t["finding"] for t in r["testssl"] if t["id"] == prefix or t["id"].startswith(prefix + " ")]


def ok(h):
    return bool(h) and (h["https"]["status"] > 0 or h["http"]["status"] > 0)


DMARC_OF = {}  # mail domain -> its own DMARC records, filled in main() for organisational-domain fallback


def dmarc_policy(r):
    """(policy, inherited-from) per RFC 7489: own p=, else the organisational domain's sp= or p=."""
    em = r["email"]
    if em["dmarc"]:
        m = re.search(r"\bp=([a-z]+)", em["dmarc"][0], re.I)
        return (m.group(1).lower() if m else "none"), ""
    org = registrable(em["domain"])
    rec = (em.get("dmarc_org") or {}).get("record") or (DMARC_OF.get(org) if org != em["domain"] else None)
    if not rec:
        return "", ""
    m = re.search(r"\bsp=([a-z]+)", rec[0], re.I) or re.search(r"\bp=([a-z]+)", rec[0], re.I)
    return (m.group(1).lower() if m else "none"), org


def summarise(r, meta, ca_path=None):
    pqc = r.get("pqc") or {}
    kems = " ".join(finding(r, "FS_KEMs"))
    dmarc, dmarc_from = dmarc_policy(r)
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
        "pqc_pref": bool(pqc.get("server_prefers_hybrid")),
        "pq_pref_known": "server_prefers_hybrid" in pqc,  # older scans lack this probe: unknown, not no
        # Every post-quantum group testssl saw, plus what our own OpenSSL probes confirmed.
        "pq_groups": sorted({g for g in kems.split() if "MLKEM" in g or "Kyber" in g}
                            | {g for g in ("X25519MLKEM768", "SecP256r1MLKEM768") if pqc.get(g)}),
        "pq_hrr": bool(pqc.get("server_prefers_hybrid")), "pq_browser": pqc.get("browser_offer") or "",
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
        "dmarc": dmarc, "dmarc_from": dmarc_from,
        "mta_sts": bool(r["email"]["mta_sts"]),
        "dkim_weak": [f'{d["selector"]} ({d["bits"]} bits)' for d in r["email"]["dkim"]
                      if d["type"] == "rsa" and (d["bits"] or 4096) < 2048],
        "dkim_min": min((d["bits"] for d in r["email"]["dkim"] if d["type"] == "rsa" and d["bits"]), default=0),
        "p256_cas": camod.chain_p256_cas(r), "cert_days": cert_days_left(r), "cert_due": cert_expiring(r),
        "domain_days": domain_days(r["host"]),
        "domain_state": domain_state(r["host"]),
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
<ul><li><a href="/" class="home"><strong>{t("site.name")}</strong></a></li><li>{t("site.tagline")}</li></ul>
<ul><li><button id="theme" type="button" class="outline secondary" hidden>Theme: auto</button></li></ul>
</nav></header>
<main class="container">
{body}
</main>
<footer class="container"><p><small>{md("site.footer", inline=True, repo=repo)}</small></p></footer>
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


def stacked_bar(sig, u):
    """One bar split by each site's highest tier, darkest first; SVG because the CSP blocks inline styles."""
    top = Counter(max(sig.badge(r))[0] for r in u if sig.member(r))  # highest tier level per site
    names = t(f"signals.{sig.slug}.stack")
    total, x, rects, legend = len(u) or 1, 0.0, [], []
    for lv, c in sorted(top.items(), reverse=True):
        text = names[f"t{lv}"]
        w = 100 * c / total
        rects.append(f'<rect class="t{lv}" x="{x:.2f}" width="{w:.2f}" height="1"><title>{escape(text)}: {c}</title></rect>')
        legend.append(f'<span class="t{lv}">{escape(text)} {c}</span>')
        x += w
    return (f'<svg class="stack" viewBox="0 0 100 1" preserveAspectRatio="none" role="img">'
            f'<rect class="track" width="100" height="1"/>{"".join(rects)}</svg>'
            f'<p class="stack-legend">{"".join(legend)}</p>')


def card(sig, rows, link=True):
    u = [r for r in rows if sg.applies(sig, r)]
    n = sum(1 for r in u if sig.member(r))
    bar = (stacked_bar(sig, u) if sig.good and callable(sig.badge) and n and isinstance(sig.badge(next(r for r in u if sig.member(r))), list)
           else f'<progress value="{n}" max="{len(u) or 1}" class="{"good" if sig.good else "bad"}"></progress>')
    inner = (f'<article class="metric"><header>{escape(sig.label)}</header><p class="big">{n}</p>{bar}'
             f'<small>{t("common.card_note", pct=pct(n, len(u)), total=len(u), note=escape(sig.note))}</small></article>')
    return f'<a class="metric-link" href="{sg.href(sig)}">{inner}</a>' if link else inner


def card_grids(rows, link=True):
    out = ""
    for head, sigs in ((t("common.good_heading"), sg.GOOD), (t("common.bad_heading"), sg.BAD)):
        # A problem nobody here has is noise; good signals stay even at zero, to show the gap.
        cards = "".join(card(s, rows, link) for s in sigs
                        if s.card and (s.good or any(sg.applies(s, r) and s.member(r) for r in rows)))
        out += f'<h2>{head}</h2><div class="grid metrics">{cards}</div>'
    return out


def uni(host):
    # Punycode labels to Unicode, for display only; URLs, data and search.json keep the xn-- form.
    def label(x):
        try:
            return idna.decode(x) if x.lower().startswith("xn--") else x
        except idna.IDNAError:
            return x
    return ".".join(label(x) for x in host.split("."))


def uni_text(s):
    return re.sub(r"[\w.-]*xn--[\w.-]*", lambda m: uni(m.group(0)), s)


def ext_link(host):
    h, u = escape(host), escape(uni(host))
    return (f'<a class="ext" href="https://{h}/" target="_blank" rel="noopener noreferrer" '
            f'aria-label="Open {u} in a new tab" title="Open {u} over HTTPS in a new tab"></a>')


def site_cell(r):
    name = f'<br><small>{escape(r["n"])}</small>' if r["n"] else ""
    return f'<td><a href="/h/{r["h"]}/">{escape(uni(r["h"]))}</a>{ext_link(r["h"])}{name}</td>'


def subset(rows, which):
    return [r for r in rows if sg.UNIVERSE[which](r)]


def site_item(r):
    name = f' <small>{escape(r["n"])}</small>' if r["n"] else ""
    sigs = sg.badges(r) if scanned(r) else f'<span class="sig na">{t("common.unreachable_badge")}</span>'
    return (f'<li><div><a href="/h/{r["h"]}/">{escape(uni(r["h"]))}</a>{ext_link(r["h"])}{name}</div>'
            f'<div class="sigs">{sigs}</div></li>')


def scanned(r):
    # TLS-serving sites with a bad cert or odd cipher fail curl but were still scanned.
    return r["v4"] or r["v6"] or r["https"]


def unreachable_section(unreach):
    if not unreach:
        return ""
    links = ", ".join(f'<a href="/h/{r["h"]}/">{escape(uni(r["h"]))}</a>' for r in unreach)
    return (f'<section class="unreachable"><h2>{t("common.unreachable_heading", n=len(unreach))}</h2>'
            f'<p><small>{t("common.unreachable_note")}</small></p>'
            f'<p class="hostlist">{links}</p></section>')


def host_list(members):
    reach = [r for r in members if scanned(r)]
    unreach = [r for r in members if not scanned(r)]
    return (f'<input type="search" data-filter="hosts" placeholder="{t('common.filter_hosts')}">'
            f'<ul class="sites" id="hosts">' + ("".join(site_item(r) for r in reach) or f"<li>{t('common.no_reachable')}</li>")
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
    "pqc": lambda r: escape(", ".join(r["pq_groups"])) or "—",
    "prefers-pqc": _pq_pref,
    "emsign": lambda r: escape(" ← ".join(r["emsign_chain"])) or "—",
    "legacy-tls": _detail("legacy"),
    "cert-problems": _detail("cert"),
    "broken-ciphers": _detail("ciphers"),
    "eol-software": _detail("eol"),
    "hsts": _hsts,
    "tls13": lambda r: escape(", ".join(r["tls_offered"])) or "—",
    "hsts-preload": _preload_status,
    "caa": _caa,
    "caa-mismatch": (lambda r: escape(
        f"authorizes {', '.join(c for c in r['caa_list'] if c != ';') or 'no CA'}; issued by {r['ca_org']}")),
    "dmarc-weak": lambda r: escape(("p=" + r["dmarc"] + (f" (sp= inherited from {r['dmarc_from']})" if r["dmarc_from"] else ""))
                                   if r["dmarc"] else "no DMARC record, here or on the organisational domain"),
    "bad-spf": _detail("spf"),
    "domain-expiring": lambda r: escape(domain_detail(r)),
    "broken-mx": lambda r: "<br>".join(escape(f"{m} {why}") for m, why in r["mx_broken"]),
    "cert-expiring": lambda r: f'in {r["cert_due"]} days' if r["cert_due"] else "today",
    "geofenced": lambda r: escape(", ".join(r["geo_blocked"])),
    "weak-dkim": lambda r: escape(", ".join(r["dkim_weak"])) or "—",
    "p256-root": lambda r: escape(", ".join(r["p256_cas"])) or "—",
}

# Per-view row order; the rest sort by host. Preload sorts on-list and submittable first.
VIEW_SORT = {"domain-expiring": lambda r: (DOMAIN_RANK[r["domain_state"]], r["domain_days"] or 0, r["h"]),
             "cert-expiring": lambda r: (r["cert_due"], r["h"]),
             "hsts-preload": _preload_rank,
             "prefers-pqc": lambda r: (not r["pq_hrr"], r["h"])}


def focus_row(r, cell):
    return f'<tr>{site_cell(r)}{("<td>" + cell(r) + "</td>") if cell else ""}</tr>'


def focus_table(members, header, cell, tid="hosts", split=True):
    reach = [r for r in members if scanned(r) or not split]
    unreach = [r for r in members if not scanned(r) and split]
    head = "<tr><th>Site</th>" + (f"<th>{escape(header)}</th>" if header else "") + "</tr>"
    return (f'<input type="search" data-filter="{tid}" placeholder="{t('common.filter_hosts')}">'
            f'<table id="{tid}"><thead>{head}</thead><tbody>'
            + ("".join(focus_row(r, cell) for r in reach) or f'<tr><td colspan="99">{t("common.no_reachable")}</td></tr>')
            + "</tbody></table>" + unreachable_section(unreach))


# Views with a second tab for the sites without: slug -> (anchor, detail cell); labels in text.yml.
TABS = {
    "hsts": ("without", _detail("hsts")),
    "tls13": ("without", lambda r: escape(", ".join(r["tls_offered"])) or "—"),
    "pqc": ("classical", lambda r: escape(r["tls_max"]) or "—"),
    "ipv6": ("ipv4-only", lambda r: escape(r["detail"].get("ipv6", "")) or "—"),
}


REST_SORT = {"hsts": lambda r: (-r["hsts_secs"], r["h"])}  # short max-ages lead the "without" tab
SUBTIERS = {"pqc": ["prefers-pqc"], "hsts": ["hsts-preload"]}


def check_page(sig, rows):
    u = subset(rows, sig.universe)
    key = VIEW_SORT.get(sig.slug, lambda r: r["h"])
    members = sorted((r for r in u if sig.member(r)), key=key)
    cell = DETAIL.get(sig.slug)
    header = t(f"signals.{sig.slug}.column") if cell else None
    intro = "<p>" + t("check.intro", n=len(members), total=len(u), note=escape(sig.note), pct=pct(len(members), len(u))) + "</p>"
    if sig.slug in TABS:
        anchor, oc = TABS[sig.slug]
        tabs = t(f"signals.{sig.slug}.tabs")
        tab, other_tab, oh = tabs["with"], tabs["without"], tabs["column"]
        rest = sorted((r for r in u if not sig.member(r)), key=REST_SORT.get(sig.slug, lambda r: r["h"]))
        lists = (f'<div class="tabs"><nav><a href="#with">{escape(tab)} ({len(members)})</a>'
                 f'<a href="#{anchor}">{escape(other_tab)} ({len(rest)})</a></nav>'
                 f'<section id="with">{focus_table(members, header, cell)}</section>'
                 f'<section id="{anchor}">{focus_table(rest, oh, oc, "rest")}</section></div>')
    else:
        # A lapsed domain is often why a site is unreachable, so registration lists every member in full.
        lists = focus_table(members, header, cell, split=sig.slug != "domain-expiring")
    subs = " · ".join(f'<a href="/check/{t}/">{escape(sg.BY_SLUG[t].label)}: '
                      f'{sum(1 for r in u if sg.BY_SLUG[t].member(r))} →</a>' for t in SUBTIERS.get(sig.slug, []))
    intro += f"<p>{subs}</p>" if subs else ""
    body = f"<h1>{escape(sig.label)}</h1><p><small>{escape(sig.why)}</small></p>" + intro + lists
    return page(f"check/{sig.slug}", t("check.title", label=sig.label), t("check.description", note=sig.note), body)


def about_page():
    c = t("about.table")
    sigs = "".join(f'<tr><td>{c["good"] if x.good else c["bad"]}</td><td><a href="{sg.href(x)}">{escape(x.label)}</a></td>'
                   f"<td><small>{escape(x.why)}</small></td></tr>" for x in sg.SIGNALS)
    body = (md("about.body") + f'<table><thead><tr><th>{c["kind"]}</th><th>{c["signal"]}</th><th>{c["why"]}</th></tr></thead>'
            f"<tbody>{sigs}</tbody></table>")
    return page("about", t("about.title"), t("about.description"), body)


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
    body = f"""<h1>{t("ca.heading")}</h1>
{md("ca.intro", scanned=d["scanned"])}
{camod.sankey_svg(d['e_ir'], d['e_ro'], d['int_org'], d['root_org'])}
{md("ca.algos", total=tot, rsa=pct(algo["RSA"], tot), ecdsa=pct(algo["ECDSA"], tot), p256=p256)}
<h2>{t("ca.roots_heading", n=len(roots))}</h2>
<input type="search" data-filter="roots" placeholder="{t("ca.roots_filter")}">
<table id="roots"><thead><tr><th>Root CA</th><th>Sites</th><th>Key</th><th>Chrome status</th></tr></thead><tbody>{rootrows}</tbody></table>
<h2>{t("ca.inters_heading", n=len(inters))}</h2>
<input type="search" data-filter="inters" placeholder="{t("ca.inters_filter")}">
<table id="inters"><thead><tr><th>Intermediate CA</th><th>Sites</th><th>Key</th><th>Signed by</th></tr></thead><tbody>{interrows}</tbody></table>"""
    return page("meta/ca", t("ca.title"), t("ca.description"), body)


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
        label = t("caa.blocked") if dom == ";" else (
            f'{escape(dom)} <small>({escape(CAA_ORG[dom])})</small>' if dom in CAA_ORG else escape(dom))
        return (f'<tr><td>{label}</td><td>{c}</td>'
                f'<td><progress value="{c}" max="{n}"></progress> {pct(c, n)}</td></tr>')
    body = f"""<h1>{t("caa.heading")}</h1>
{md("caa.intro", covered=len(with_caa), sites=len(rows), inherited=inherited, single=single)}
<input type="search" data-filter="caa" placeholder="{t("caa.filter")}">
<table id="caa"><thead><tr><th>Authorized CA</th><th>Sites</th><th>Share</th></tr></thead>
<tbody>{"".join(crow(d, c) for d, c in cnt.most_common())}</tbody></table>"""
    return page("meta/caa", t("caa.title"), t("caa.description"), body)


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
    table = (f'<input type="search" data-filter="hosts" placeholder="{t('common.filter_hosts')}">'
             f'<table id="hosts"><thead><tr><th>Site</th><th>Flagged key</th></tr></thead>'
             f'<tbody>{"".join(frow(r) for r in flagged)}</tbody></table>') if flagged else \
            f"<p>{t('badkeys.none')}</p>"
    body = (f'<h1>{t("badkeys.heading")}</h1>{md("badkeys.intro", tls=tls_n, dkim=dkim_n, dnssec=dnssec_n)}'
            f'<p>{t("badkeys.flagged", n=len(flagged))}</p>' + table)
    return page("meta/badkeys", t("badkeys.title"), t("badkeys.description"), body)


def kv(rows):
    return "<dl>" + "".join(f"<dt>{escape(k)}</dt><dd>{v}</dd>" for k, v in rows) + "</dl>"


def signal_table(r):
    rows = []
    for x in sg.SIGNALS:
        if not x.badge or not sg.applies(x, r) or not x.member(r):
            continue  # badge-less tiers (prefers PQC, preload) are part of the PQC and HSTS rows
        cell = DETAIL.get(x.slug)
        detail = cell(r) if cell else ""
        rows.append(f'<tr><td>{sg.badge(x, r)}</td><td>{escape(x.label)}'
                    f'{"<br><small>" + detail + "</small>" if detail and detail != "—" else ""}</td>'
                    f"<td><small>{escape(x.why)}</small></td></tr>")
    missing = [x.label for x in sg.GOOD if sg.applies(x, r) and not x.member(r)]
    miss = "<p><small>" + t("host.missing", list=escape(", ".join(missing))) + "</small></p>" if missing else ""
    c = t("host.signal_columns")
    table = (f'<table><thead><tr><th>{c["signal"]}</th><th>{c["detail"]}</th><th>{c["why"]}</th></tr></thead>'
             f'<tbody>{"".join(rows)}</tbody></table>') if rows else f'<p>{t("host.not_scanned")}</p>' 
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
        leaf = kv([("Names", escape(uni_text(g("cert_subjectAltName"))) or "–"), ("Issuer", escape(g("cert_caIssuers")) or "–"),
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
                   + (f"<p>{t('host.intermediates')}</p><ol>{''.join(inter)}</ol>" if inter else "") + "</article>")
    return "".join(out) if by.get(f"cert {tags[0]}".strip()) else f"<p>{t('host.no_cert')}</p>"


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


MIRRORS = geo.mirrors()


def host_page(raw, s, c):
    h = s["h"]

    def http(f):
        x = raw["http"][f]
        if not x:
            return "no address"
        return " · ".join(f'{sch}: {x[sch]["status"] or "failed (curl " + str(x[sch]["curl_exit"]) + ")"}'
                          + (f' → {escape(uni_text(x[sch]["redirect"]))}' if x[sch]["redirect"] else "") for sch in ("https", "http"))
    pqc = raw.get("pqc") or {}
    em = raw["email"]
    dkim = ", ".join(f'{d["selector"]} ({d["type"]}{" " + str(d["bits"]) if d["bits"] else ""})' for d in em["dkim"]) or "none found"
    findings = "".join(f'<tr><td>{escape(t["id"])}</td><td>{escape(t["severity"])}</td><td>'
                       + ('<a href="#certificates">PEM, see Certificates</a>' if re.match(r"(cert|intermediate_cert) <", t["id"]) else escape(uni_text(t["finding"])))
                       + "</td></tr>" for t in raw["testssl"])
    idn = f' <small>{escape(h)}</small>' if uni(h) != h else ""
    body = f"""<h1>{escape(uni(h))}{idn}{ext_link(h)}</h1>
<p>{escape(s["n"]) + " · " if s["n"] else ""}<a href="/g/{slug(s["g"])}/">{escape(s["g"])}</a></p>
<p class="sigs">{"".join(sg.badge(x, s) for x in sg.present(s) if x.badge)}</p>
<h2>{t("host.signals_heading")}</h2>
{signal_table(s)}
<h2>{t("host.reachability_heading")}</h2>
{kv([("IPv4", escape(", ".join(raw["dns"]["a"])) or "none"), ("IPv6", escape(", ".join(raw["dns"]["aaaa"])) or "none"),
     ("Over IPv4", http("v4")), ("Over IPv6", http("v6")), ("DNSSEC", "yes" if raw["dns"]["dnssec"] else "no"),
     ("CAA", escape(" ".join(raw["dns"]["caa"])) or "none"), ("Network", where.network(h)),
     *([(t("host.mirror"), geo.mirror_link(MIRRORS[h]) + " " + t("host.mirror_note"))] if h in MIRRORS else [])])}
<h2>{t("host.tls_heading")}</h2>
{kv([("TLS 1.3", "yes" if s["tls13"] else "no"), ("TLS 1.0", "offered" if s["tls10"] else "no"),
     ("X25519MLKEM768", "yes" if pqc.get("X25519MLKEM768") else "no"),
     ("SecP256r1MLKEM768", "yes" if pqc.get("SecP256r1MLKEM768") else "no"),
     ("Group chosen for a browser-like offer", escape(pqc.get("browser_offer") or "–")),
     ("Forces hybrid when the client ranks X25519 first", "yes" if pqc.get("server_prefers_hybrid") else "no"),
     ("KEMs (testssl)", escape(" ".join(finding(raw, "FS_KEMs"))) or "none"),
     ("Legacy or weak ciphers offered", escape(", ".join(t["id"][len("cipherlist_"):] for t in raw["testssl"]
         if t["id"].startswith("cipherlist_") and t["severity"] not in ("OK", "INFO"))) or "none"),
     ("emSign root", escape(", ".join(s["emsign"])) or "no")])}
<h2 id="certificates">{t("host.certs_heading")}</h2>
{certs(raw)}
<h2>{t("host.email_heading")}</h2>
{kv([("Domain", escape(em["domain"])), ("MX", escape(", ".join(em["mx"])) or "none"), ("SPF", escape(" ".join(em["spf"])) or "none"),
     ("DMARC", escape(" ".join(em["dmarc"])) or "none"), ("MTA-STS", "yes" if em["mta_sts"] else "no"),
     ("TLS-RPT", "yes" if em["tls_rpt"] else "no"), ("DKIM (common selectors)", escape(dkim))])}
<h2>{t("host.findings_heading")}</h2>
<p><a href="{repo}/tree/master/results/{rel(h)}">Raw JSON</a> ·
<a href="{repo}/commits/master/results/{rel(h)}">History</a></p>
<input type="search" data-filter="findings" placeholder="{t("host.findings_filter")}">
<table id="findings"><thead><tr><th>Id</th><th>Severity</th><th>Finding</th></tr></thead><tbody>{findings}</tbody></table>"""
    desc = (", ".join(sg.badge_text(x, s) for x in sg.present(s) if x.badge) + f'. TLS 1.3 {"yes" if s["tls13"] else "no"}, post-quantum key agreement {"yes" if s["pqc"] else "no"}, '
            f'IPv6 {"yes" if s["v6"] else "no"}, DMARC {s["dmarc"] or "none"}.')
    return page(f"h/{h}", t("host.title", host=uni(h)), desc, body)


def main():
    shutil.rmtree(out, ignore_errors=True)
    shutil.copytree(root / "site", out)
    where.load()
    meta = {}
    for line in (root / "domains/hosts.tsv").read_text().splitlines()[1:]:
        h, n, g = line.split("\t")
        meta[h] = {"n": n, "g": g}
    raws, rows = {}, []
    for d in sorted(p.parent for p in (root / "results").rglob("dns.json")):
        raw = load(d)
        raws[raw["host"]] = raw
    ca_data = camod.analyze(raws)
    DMARC_OF.update({raw["email"]["domain"]: raw["email"]["dmarc"] for raw in raws.values() if raw["email"]["dmarc"]})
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
        mx = [m for m in raws[r["h"]]["email"]["mx"] if "." in m or ":" in m]  # older scans stored dig timeout words
        r["mx_broken"], r["mx_count"] = where.mx_problems(mx), len(mx)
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
        body = (f'<h1>{escape(g)}</h1><p>{t("group.intro", n=len(rs), live=glive)}</p>'
                + card_grids(rs, link=False) + f'<h2>{t("group.sites_heading")}</h2>' + host_list(sorted(rs, key=lambda r: r["h"])))
        urls.append(page(f"g/{slug(g)}", t("group.title", group=g), t("group.description", n=len(rs), group=g), body))
    for r in rows:
        urls.append(host_page(raws[r["h"]], r, raws[r["h"]]["checks"]))
    for x in sg.SIGNALS:
        if not x.href:
            urls.append(check_page(x, rows))
    urls.append(about_page())
    urls.append(ca_page(raws, ca_data))
    urls.append(caa_page(rows))
    urls.append(badkeys_page(rows))
    urls.append(mail.mail_page(raws, rows, page, site_cell))
    urls.append(registrar.registrar_page(rows, RDAP, page, site_cell))
    urls.append(geo.geo_page(rows, page, host_list, site_cell))
    urls.append(where.geo_page(raws, rows, page, site_cell))
    urls.append(where.asn_page(raws, rows, page, site_cell))
    urls.append(software.software_page(raws, rows, page, site_cell, where._details))
    live = sum(1 for r in rows if r["v4"] or r["v6"])
    groups = " · ".join(f'<a href="/g/{slug(g)}/">{escape(g)}</a> <small>{len(rs)}</small>'
                        for g, rs in sorted(by.items(), key=lambda x: -len(x[1])))
    body = f"""<h1>{t("site.name")}</h1>
{md("home.intro", sites=len(rows), live=live)}
<input type="search" id="q" placeholder="{t("home.search_placeholder", sites=len(rows))}" autocomplete="off" aria-controls="results">
<p id="count" data-many="{escape(t("home.search_many"))}" data-some="{escape(t("home.search_some"))}"><small>{t("home.search_hint")}</small></p>
<ul class="sites" id="results" data-unscanned="{escape(t("common.unreachable_badge"))}"></ul>
<noscript><p>{t("home.noscript")}</p></noscript>
<script src="/search.js" defer></script>
{card_grids(rows)}
<h2>{t("home.groups_heading")}</h2>
<p class="hostlist">{groups}</p>"""
    dataset = {"@context": "https://schema.org", "@type": "Dataset", "name": "Pulse: Indian government website security",
               "description": "Daily TLS, post-quantum, IPv6 and email security scans of Indian government websites.",
               "url": base + "/", "license": "https://creativecommons.org/publicdomain/zero/1.0/",
               "distribution": [{"@type": "DataDownload", "encodingFormat": "application/json", "contentUrl": base + "/data.json"}]}
    urls.insert(0, page("", t("home.title"), t("home.description"), body, dataset))
    (out / "sitemap.xml").write_text('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
                                     + "".join(f"<url><loc>{escape(u)}</loc></url>\n" for u in urls) + "</urlset>\n")
    (out / "robots.txt").write_text(f"User-agent: *\nAllow: /\nSitemap: {base}/sitemap.xml\n")
    print(f"{len(urls)} pages")


main()

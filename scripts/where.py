"""/meta/geo and /meta/asn: where sites and mail servers are hosted, from results/*/asn.json (asn.py)."""
import json
import re
from collections import defaultdict
from html import escape
from pathlib import Path

from hosting import mail_location
from text import md, t

root = Path(__file__).resolve().parent.parent
NAMES = {
    "IN": "India", "US": "United States", "EU": "European Union", "GB": "United Kingdom", "DE": "Germany",
    "FR": "France", "NL": "Netherlands", "SG": "Singapore", "JP": "Japan", "CA": "Canada", "AU": "Australia",
    "LT": "Lithuania", "HK": "Hong Kong", "ID": "Indonesia", "PH": "Philippines", "RU": "Russia", "SE": "Sweden",
    "FI": "Finland", "BE": "Belgium", "BG": "Bulgaria", "AT": "Austria", "IE": "Ireland", "IL": "Israel",
    "GLOBAL": "Google (global, no India region)",
}
ASN, PROBLEM = {}, {}


def load():
    """host -> its address entries from asn.json, and MX host -> resolution problem."""
    ASN.clear()
    PROBLEM.clear()
    for f in (root / "results").rglob("asn.json"):
        h, j = ".".join(reversed(f.parent.relative_to(root / "results").parts)), json.loads(f.read_text())
        ASN[h] = j["ips"]
        if j.get("problem"):
            PROBLEM[h] = j["problem"]


def country(cc):
    flag = "".join(chr(0x1F1E6 + ord(c) - 65) for c in cc) if len(cc) == 2 and cc.isalpha() else ""
    return f"{flag} {NAMES.get(cc, cc)}".strip()


def classify(places):
    places = places - {"??"}  # an address DB-IP cannot place is neither India nor abroad
    if not places:
        return None
    return "india" if places == {"IN"} else "abroad" if "IN" not in places else "mixed"


def site_hosting(host):
    """(bucket, countries, CDN names) for a site: india, abroad, mixed, cdn, or None without a public address."""
    ips = [e for e in ASN.get(host, []) if not e.get("private")]
    own = [e for e in ips if not e.get("cdn")]
    cdns = sorted({e["cdn"] for e in ips if e.get("cdn")})
    if not ips:
        return None, set(), cdns
    if not own:
        return "cdn", set(), cdns
    places = {e.get("cc") or "??" for e in own}
    return classify(places), places, cdns


def mail_hosting(mx):
    """(bucket, countries, documented) for a mail domain's MX hosts; documented when any provider location is known."""
    places, documented = set(), False
    for m in mx:
        loc = mail_location(m)
        if loc:
            places.add(loc)
            documented = True
        else:
            places |= {e.get("cc") or "??" for e in ASN.get(m.rstrip(".").lower(), []) if not e.get("private") and not e.get("cdn")}
    return classify(places), places, documented


MX_PROBLEMS = {
    "nxdomain": "does not exist", "servfail": "fails to resolve (SERVFAIL)", "cname": "is a CNAME (RFC 2181)",
    "no address": "has no A or AAAA address", "ip": "is an IP address, not a hostname (RFC 5321)",
    "private": "resolves only to private or loopback addresses",
}


def mx_problems(mx):
    """[(MX host, reason)] for MX records that cannot take mail; a null MX (RFC 7505) is fine."""
    out = []
    for m in mx:
        m = m.rstrip(".").lower()
        if not m:
            continue
        if re.fullmatch(r"[\d.]+|[0-9a-f:]+", m):
            out.append((m, MX_PROBLEMS["ip"]))
            continue
        ips = ASN.get(m)
        problem = PROBLEM.get(m)
        if problem:
            out.append((m, MX_PROBLEMS[problem]))
        elif ips and all(e.get("private") for e in ips):
            out.append((m, MX_PROBLEMS["private"]))
    return out


def network(host):
    """Host page cell: each address with its network and country."""
    return "<br>".join(
        escape(e["ip"]) + " " + (escape("private address") if e.get("private") else escape(
            f'{e.get("org", "unknown network")}' + (f' (AS{e["asn"]})' if e.get("asn") else "")
            + (f', anycast {e["cdn"]}' if e.get("cdn") else f', {country(e["cc"])}' if e.get("cc") else "")))
        for e in ASN.get(host, [])) or "none"


def _details(label, count, total, items, head):
    return (f'<tr><td><details><summary>{label}</summary><table><thead><tr>{head}</tr></thead>'
            f'<tbody>{items}</tbody></table></details></td>'
            f'<td class="share">{count} <small>{round(100 * count / (total or 1))}%</small>'
            f'<progress value="{count}" max="{total or 1}"></progress></td></tr>')


def mail_domains(raws):
    """mail domain -> (MX list, hosts), as on /meta/mail."""
    out = {}
    for h, raw in raws.items():
        em = raw["email"]
        mx = [m for m in em["mx"] if "." in m]
        if mx:
            out.setdefault(em["domain"], (mx, []))[1].append(h)
    return out


def geo_page(raws, rows, page, site_cell):
    by_host = {r["h"]: r for r in rows}
    web = {r["h"]: site_hosting(r["h"]) for r in rows}
    web = {h: v for h, v in web.items() if v[0]}
    sites_in = defaultdict(list)
    for h, (b, places, cdns) in web.items():
        for p in places:
            sites_in[country(p)].append(h)
        for c in cdns if b == "cdn" else []:
            sites_in[t("hosting.cdn_row", cdn=c)].append(h)
    doms = mail_domains(raws)
    mail = {d: mail_hosting(mx) for d, (mx, _) in doms.items()}
    mail = {d: v for d, v in mail.items() if v[0]}
    mail_in = defaultdict(list)
    for d, (_, places, _) in mail.items():
        for p in places:
            mail_in[country(p)].append(d)
    n = lambda xs, b: sum(1 for v in xs.values() if v[0] == b)

    def rep(d):
        hs = sorted(doms[d][1])
        return by_host[d if d in hs else hs[0]]

    site_rows = "".join(_details(escape(c), len(hs), len(web), "".join(f"<tr>{site_cell(by_host[h])}</tr>" for h in sorted(hs)),
                                 "<th>Site</th>") for c, hs in sorted(sites_in.items(), key=lambda x: -len(x[1])))
    mail_rows = "".join(_details(escape(c), len(ds), len(mail), "".join(
        f'<tr>{site_cell(rep(d))}<td><small>{escape(", ".join(doms[d][0]))}</small></td></tr>' for d in sorted(ds)),
        "<th>Site</th><th>MX</th>") for c, ds in sorted(mail_in.items(), key=lambda x: -len(x[1])))
    body = f"""<h1>{t("hosting.heading")}</h1>
{md("hosting.intro", sites=len(web), india=n(web, "india"), abroad=n(web, "abroad"), mixed=n(web, "mixed"), cdn=n(web, "cdn"),
    domains=len(mail), mail_india=n(mail, "india"), mail_abroad=n(mail, "abroad"), mail_mixed=n(mail, "mixed"))}
<h2>{t("hosting.sites_heading")}</h2>
<input type="search" data-filter="sites-by-country" placeholder="{t("hosting.filter")}">
<table id="sites-by-country"><thead><tr><th>{t("hosting.where")}</th><th>Sites</th></tr></thead><tbody>{site_rows}</tbody></table>
<h2>{t("hosting.mail_heading")}</h2>
{md("hosting.mail_note")}
<input type="search" data-filter="mail-by-country" placeholder="{t("hosting.filter")}">
<table id="mail-by-country"><thead><tr><th>{t("hosting.where")}</th><th>Mail domains</th></tr></thead><tbody>{mail_rows}</tbody></table>
<p><small>{md("hosting.credit", inline=True)}</small></p>"""
    return page("meta/geo", t("hosting.title"), t("hosting.description"), body)


def asn_page(raws, rows, page, site_cell):
    by_host = {r["h"]: r for r in rows}
    nets = defaultdict(lambda: {"sites": set(), "mx": set(), "cc": set(), "org": "", "as_cc": "", "cdn": ""})
    mx_hosts = {m.rstrip(".").lower() for mx, _ in mail_domains(raws).values() for m in mx}
    for h, ips in ASN.items():
        for e in ips:
            if not e.get("asn"):
                continue
            x = nets[e["asn"]]
            x["org"], x["as_cc"] = e.get("org", ""), e.get("as_cc") or ""
            if e.get("cdn"):
                x["cdn"] = e["cdn"]
            elif e.get("cc"):
                x["cc"].add(e["cc"])
            if h in by_host:
                x["sites"].add(h)
            if h in mx_hosts:
                x["mx"].add(h)
    total = len({h for x in nets.values() for h in x["sites"]})

    def label(a, x):
        where = ", ".join([country(c) for c in sorted(x["cc"])] + ([t("hosting.anycast")] if x["cdn"] else []))
        return (f'AS{a} {escape(x["org"])} <small>{escape(where)}'
                + (f' · {t("asn.registered", cc=country(x["as_cc"]))}' if x["as_cc"] else "") + "</small>")

    def items(x):
        return ("".join(f"<tr>{site_cell(by_host[h])}</tr>" for h in sorted(x["sites"]))
                + "".join(f'<tr><td>{t("asn.mail_server")} <small>{escape(m)}</small></td></tr>' for m in sorted(x["mx"])))
    order = sorted(nets.items(), key=lambda kv: (-len(kv[1]["sites"]), -len(kv[1]["mx"]), kv[0]))
    body_rows = "".join(_details(label(a, x), len(x["sites"]), total, items(x), "<th>Site or mail server</th>") for a, x in order)
    body = f"""<h1>{t("asn.heading")}</h1>
{md("asn.intro", networks=len(nets), sites=total)}
<input type="search" data-filter="asn" placeholder="{t("asn.filter")}">
<table id="asn"><thead><tr><th>Network</th><th>Sites</th></tr></thead><tbody>{body_rows}</tbody></table>
<p><small>{md("hosting.credit", inline=True)}</small></p>"""
    return page("meta/asn", t("asn.title"), t("asn.description"), body)

"""/meta/mail: which providers receive mail for each domain, from its MX records."""
import re
from collections import Counter, defaultdict
from html import escape

import where
from checks import registrable
from hosting import mail_location
from text import md, t

# MX host suffix -> provider; the longest matching suffix wins.
PROVIDERS = {
    "google.com": "Google Workspace", "googlemail.com": "Google Workspace",
    "mgovcloud.in": "Zoho mGovCloud", "zoho.in": "Zoho Mail", "zoho.com": "Zoho Mail",
    "zoho.eu": "Zoho Mail", "zohomail.com": "Zoho Mail",
    "outlook.com": "Microsoft 365", "nic.in": "NIC",
    "mailhostbox.com": "Mailhostbox", "webhostbox.net": "Mailhostbox",
    "hostinger.com": "Hostinger", "hostinger.in": "Hostinger",
    "secureserver.net": "GoDaddy", "mailgun.org": "Mailgun", "rediffmailpro.com": "Rediffmail Pro",
    "stackmail.com": "Stackmail", "yahoodns.net": "Yahoo", "emailsrvr.com": "Rackspace",
    "spamexperts.com": "SpamExperts", "spamexperts.net": "SpamExperts", "spamexperts.eu": "SpamExperts",
    "sophos.com": "Sophos", "mailcontrol.com": "Forcepoint", "barracudanetworks.com": "Barracuda",
    "messagelabs.com": "Broadcom Email Security", "trendmicro.com": "Trend Micro",
    "bsnl.in": "BSNL", "sify.net": "Sify", "amazonaws.com": "Amazon SES", "amazonses.com": "Amazon SES",
    "cdot.in": "C-DOT Sandesh",
}
SELF, INVALID = t("mail.self"), t("mail.invalid")


def provider(mx, domain):
    mx = mx.strip().rstrip(".").lower()
    if re.fullmatch(r"[\d.]+|[0-9a-f:]+", mx):
        return INVALID  # IP literals: MX must be a hostname (RFC 5321)
    hits = [s for s in PROVIDERS if mx == s or mx.endswith("." + s)]
    if hits:
        return PROVIDERS[max(hits, key=len)]
    reg = registrable(domain)
    if mx == reg or mx.endswith("." + reg):
        return SELF
    return registrable(mx)


def mail_page(raws, rows, page, site_cell):
    by_host = {r["h"]: r for r in rows}
    hosts = defaultdict(list)
    mx_of = {}
    for h, raw in raws.items():
        em = raw["email"]
        mx = [m for m in em["mx"] if "." in m]  # older scans stored dig timeout words as MX
        if mx:
            mx_of[em["domain"]] = mx
            hosts[em["domain"]].append(h)
    provs = {d: sorted({provider(m, d) for m in mx}) for d, mx in mx_of.items()}
    cnt = Counter(p for ps in provs.values() for p in ps)
    multi = sum(1 for ps in provs.values() if len(ps) > 1)
    n = len(provs) or 1
    abroad = sum(1 for d, mx in mx_of.items() if where.mail_hosting(mx)[0] == "abroad")

    def hosted(p):
        # Documented provider location, else the countries its MX servers geolocate to, most common first.
        places, documented = Counter(), Counter()
        for d, mx in mx_of.items():
            for m in mx:
                if provider(m, d) != p:
                    continue
                loc = mail_location(m)
                if loc:
                    documented[loc] += 1
                else:
                    places.update({e["cc"] for e in where.ASN.get(m.rstrip(".").lower(), []) if e.get("cc") and not e.get("private")})
        if documented:
            return escape(", ".join(where.country(c) for c, _ in documented.most_common())) + f' <small>{t("mail.documented")}</small>'
        return escape(", ".join(where.country(c) for c, _ in places.most_common(3))) or "–"

    def rep(d):
        # Link the host that is the mail domain itself, else its first host.
        hs = sorted(hosts[d])
        return by_host[d if d in hs else hs[0]]

    def prow(p, c):
        doms = sorted(d for d, ps in provs.items() if p in ps)
        items = "".join(f'<tr>{site_cell(rep(d))}<td><small>{escape(", ".join(mx_of[d]))}</small></td></tr>'
                        for d in doms)
        return (f'<tr><td><details><summary>{escape(p)}</summary><table>'
                f'<thead><tr><th>Site</th><th>MX</th></tr></thead><tbody>{items}</tbody></table></details></td><td>{hosted(p)}</td>'
                f'<td class="share">{c} <small>{round(100 * c / n)}%</small><progress value="{c}" max="{n}"></progress></td></tr>')

    body = f"""<h1>{t("mail.heading")}</h1>
{md("mail.intro", domains=len(provs), self=SELF, invalid=INVALID, multi=multi, abroad=abroad)}
<input type="search" data-filter="mail" placeholder="{t("mail.filter")}">
<table id="mail"><thead><tr><th>Provider</th><th>{t("hosting.where")}</th><th>Domains</th></tr></thead>
<tbody>{"".join(prow(p, c) for p, c in cnt.most_common())}</tbody></table>"""
    return page("meta/mail", t("mail.title"), t("mail.description"), body)

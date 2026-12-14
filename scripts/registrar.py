"""/meta/registrar: who registered each domain, from results/*/registration.json (RDAP and WHOIS)."""
from collections import defaultdict
from html import escape

from checks import registrable
from text import md, t

# Spellings of one registrar across RDAP and WHOIS -> one name.
ALIAS = {
    "godaddy.com, llc": "GoDaddy", "godaddy": "GoDaddy",
    "pdr ltd. d/b/a publicdomainregistry.com": "PublicDomainRegistry (PDR)",
    "namecheap, inc.": "Namecheap", "namecheap": "Namecheap",
    "dynadot, llc": "Dynadot", "dynadot inc": "Dynadot",
    "endurance international group india private limited": "Endurance International Group India",
    "hosting concepts b.v. dba openprovider": "Openprovider",
    "hostinger operations, uab": "Hostinger",
}


def name(raw):
    return ALIAS.get(raw.strip().lower(), raw.strip()) or t("registrar.unknown")


def registrar_page(rows, rdap, page, site_cell):
    by_host = {r["h"]: r for r in rows}
    hosts = defaultdict(list)
    for r in rows:
        hosts[registrable(r["h"])].append(r["h"])
    nic = sorted(d for d in hosts if d.endswith(".gov.in") or d.endswith(".nic.in"))
    groups = defaultdict(list)
    for d in hosts:
        if d in nic:
            continue
        e = rdap.get(d)
        groups[name(e.get("registrar", "")) if e else t("registrar.no_data")].append(d)
    total = len(hosts) or 1

    def rep(d):
        hs = sorted(hosts[d])
        return by_host[d if d in hs else hs[0]]

    def share(c):
        return (f'<td class="share">{c} <small>{round(100 * c / total)}%</small>'
                f'<progress value="{c}" max="{total}"></progress></td>')

    def grow(g, doms):
        doms = sorted(doms, key=lambda d: (rdap.get(d, {}).get("expires") or "9999", d))
        items = "".join(f'<tr>{site_cell(rep(d))}<td>{escape(rdap.get(d, {}).get("expires") or "—")}</td></tr>'
                        for d in doms)
        return (f'<tr><td><details><summary>{escape(g)}</summary><table><thead><tr><th>Site</th>'
                f'<th>{t("registrar.expires")}</th></tr></thead><tbody>{items}</tbody></table></details></td>'
                f'{share(len(doms))}</tr>')

    body_rows = f'<tr><td>{t("registrar.nic")}</td>{share(len(nic))}</tr>' + "".join(
        grow(g, ds) for g, ds in sorted(groups.items(), key=lambda x: (-len(x[1]), x[0])))
    body = (f'<h1>{t("registrar.heading")}</h1>'
            f'{md("registrar.intro", domains=len(hosts), nic=len(nic), other=len(hosts) - len(nic))}'
            f'<input type="search" data-filter="registrars" placeholder="{t("registrar.filter")}">'
            f'<table id="registrars"><thead><tr><th>{t("registrar.column")}</th><th>{t("registrar.domains")}</th>'
            f'</tr></thead><tbody>{body_rows}</tbody></table>')
    return page("meta/registrar", t("registrar.title"), t("registrar.description"), body)

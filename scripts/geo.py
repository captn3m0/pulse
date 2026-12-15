# Geofencing page: IPv4 reachability of India-reachable sites from outside vantages.
# Wire into build_site.py main() with two lines:
#   import geo                                          (top-level imports)
#   urls.append(geo.geo_page(rows, page, host_table))   (next to urls.append(about_page()))
import json
from html import escape
from pathlib import Path

from text import md, t

root = Path(__file__).resolve().parent.parent

# Outside-India vantage points: results dir, column label. IPv6 is not probed from either.
VANTAGES = [("results-de", "Germany"), ("results-gh", "US (GitHub)")]


# A vantage counts as blocked by these codes only where India got a 2xx/3xx on the same scheme.
BLOCK = {401, 403, 451}
SCHEMES = ("https", "http")


def india_status():
    """host -> {scheme: IPv4 status} from the India scan."""
    out = {}
    for f in (root / "results").rglob("http.json"):
        v4 = json.loads(f.read_text()).get("v4") or {}
        out[".".join(reversed(f.parent.relative_to(root / "results").parts))] = {
            s: (v4.get(s) or {}).get("status", 0) for s in SCHEMES}
    return out


def vantage_data(base, india):
    """Map host -> (reachable over IPv4, best status seen) for one vantage dir."""
    out = {}
    for f in sorted((root / base).rglob("geo.json")):
        host = ".".join(reversed(f.parent.relative_to(root / base).parts))
        v4, home = json.loads(f.read_text()).get("v4", {}), india.get(host, {})
        codes = {s: v4.get(s, 0) for s in SCHEMES}
        blocked = all(c == 0 or (c in BLOCK and 0 < home.get(s, 0) < 400) for s, c in codes.items())
        out[host] = (not blocked, next((c for c in codes.values() if c), 0))
    return out


def blocked_abroad():
    """host -> vantage labels, for hosts that failed from every vantage that probed them."""
    india = india_status()
    data = [(label, vantage_data(base, india)) for base, label in VANTAGES]
    out = {}
    for h in {h for _, d in data for h in d}:
        seen = [(label, d[h][0]) for label, d in data if h in d]
        if not any(ok for _, ok in seen):
            out[h] = [label for label, _ in seen]
    return out


def mirrors():
    """host -> mirror URL on sarkar.icu, for geofenced sites the proxy serves."""
    f = root / "domains" / "mirror.tsv"
    return dict(line.split("\t") for line in f.read_text().splitlines()[1:]) if f.exists() else {}


def mirror_link(url):
    return f'<a href="{escape(url)}" rel="noopener">{escape(url.split("//")[1].rstrip("/"))}</a>'


def _cell(state):
    if state is None:
        return '<td><span title="not yet probed">–</span></td>'
    ok, code = state
    if ok:
        return "<td>✅</td>"
    return f"<td>❌ <small>{code}</small></td>" if code else '<td><span title="no response">❌</span></td>'


def geo_page(rows, page, host_table, site_cell):
    india_codes = india_status()
    data = {base: vantage_data(base, india_codes) for base, _ in VANTAGES}
    india = [r for r in rows if r["v4"]]  # compare IPv4 to IPv4; vantages have no IPv6

    def states(r):
        return [data[b].get(r["h"]) for b, _ in VANTAGES]

    # Only sites that fail somewhere; blocked from every vantage first, then partly blocked.
    members = sorted((r for r in india if any(x and not x[0] for x in states(r))),
                     key=lambda r: (not all(not x[0] for x in states(r) if x), r["h"]))
    open_all = sum(1 for r in india if states(r) and all(x and x[0] for x in states(r)))
    head = ("<tr><th>Site</th>"
            + "".join(f"<th>{escape(label)}</th>" for _, label in VANTAGES)
            + f'<th>{t("geofencing.mirror_column")}</th></tr>')
    mirror = mirrors()
    body_rows = []
    for r in members:
        cells = "".join(_cell(s) for s in states(r))
        link = mirror_link(mirror[r["h"]]) if r["h"] in mirror else ""
        body_rows.append(f'<tr>{site_cell(r)}{cells}<td>{link}</td></tr>')
    counts = []
    for base, label in VANTAGES:
        d = data[base]
        seen = [r for r in india if r["h"] in d]
        miss = sum(1 for r in seen if not d[r["h"]][0])
        counts.append(f'<li>{t("geofencing.vantage_count", label=label, miss=miss, seen=len(seen))}</li>')
    body = (f'<h1>{t("geofencing.heading")}</h1>'
            f'{md("geofencing.intro", india=len(india), listed=len(members), open=open_all)}'
            f'{md("geofencing.mirror_note", n=sum(1 for r in members if r["h"] in mirror))}'
            f"<ul>{''.join(counts)}</ul>"
            f'<p><small>{md("geofencing.legend", inline=True)}</small></p>'
            f'<input type="search" data-filter="hosts" placeholder="{t('common.filter_hosts')}">'
            f'<table id="hosts"><thead>{head}</thead><tbody>{"".join(body_rows)}</tbody></table>')
    return page("meta/geofencing", t("geofencing.title"), t("geofencing.description"), body)

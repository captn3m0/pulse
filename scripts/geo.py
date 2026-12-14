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


def vantage_data(base):
    """Map host -> reachable-over-IPv4 bool for one vantage dir."""
    out = {}
    for f in sorted((root / base).rglob("geo.json")):
        host = ".".join(reversed(f.parent.relative_to(root / base).parts))
        v4 = json.loads(f.read_text()).get("v4", {})
        out[host] = bool(v4.get("http") or v4.get("https"))
    return out


def blocked_abroad():
    """host -> vantage labels, for hosts that failed from every vantage that probed them."""
    data = [(label, vantage_data(base)) for base, label in VANTAGES]
    out = {}
    for h in {h for _, d in data for h in d}:
        seen = [(label, d[h]) for label, d in data if h in d]
        if not any(ok for _, ok in seen):
            out[h] = [label for label, _ in seen]
    return out


def _cell(state):
    if state is None:
        return '<td><span title="not yet probed">–</span></td>'
    return "<td>✅</td>" if state else "<td>❌</td>"


def geo_page(rows, page, host_table, site_cell):
    data = {base: vantage_data(base) for base, _ in VANTAGES}
    india = [r for r in rows if r["v4"]]  # compare IPv4 to IPv4; vantages have no IPv6

    def states(r):
        return [data[b].get(r["h"]) for b, _ in VANTAGES]

    # Only sites that fail somewhere; blocked from every vantage first, then partly blocked.
    members = sorted((r for r in india if any(x is False for x in states(r))),
                     key=lambda r: (not all(x is False for x in states(r) if x is not None), r["h"]))
    open_all = sum(1 for r in india if states(r) and all(x for x in states(r)))
    head = ("<tr><th>Site</th>"
            + "".join(f"<th>{escape(label)}</th>" for _, label in VANTAGES) + "</tr>")
    body_rows = []
    for r in members:
        cells = "".join(_cell(s) for s in states(r))
        body_rows.append(f'<tr>{site_cell(r)}{cells}</tr>')
    counts = []
    for base, label in VANTAGES:
        d = data[base]
        seen = [r for r in india if r["h"] in d]
        miss = sum(1 for r in seen if not d[r["h"]])
        counts.append(f'<li>{t("geofencing.vantage_count", label=label, miss=miss, seen=len(seen))}</li>')
    body = (f'<h1>{t("geofencing.heading")}</h1>'
            f'{md("geofencing.intro", india=len(india), listed=len(members), open=open_all)}'
            f"<ul>{''.join(counts)}</ul>"
            f'<p><small>{md("geofencing.legend", inline=True)}</small></p>'
            f'<input type="search" data-filter="hosts" placeholder="{t('common.filter_hosts')}">'
            f'<table id="hosts"><thead>{head}</thead><tbody>{"".join(body_rows)}</tbody></table>')
    return page("meta/geofencing", t("geofencing.title"), t("geofencing.description"), body)

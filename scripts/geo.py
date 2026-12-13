# Geofencing page: sites reachable from India but not from Berlin (results-de/*/geo.json).
# Wire into build_site.py main() with two lines:
#   import geo                                          (top-level imports)
#   urls.append(geo.geo_page(rows, page, host_table))   (next to urls.append(about_page()))
import json
from html import escape
from pathlib import Path

root = Path(__file__).resolve().parent.parent


def geo_data():
    """Map host -> reachable-from-Berlin bool, from results-de/<reverse-dns>/geo.json."""
    out = {}
    base = root / "results-de"
    for f in sorted(base.rglob("geo.json")):
        host = ".".join(reversed(f.parent.relative_to(base).parts))
        out[host] = bool(json.loads(f.read_text()).get("reachable"))
    return out


def geo_page(rows, page, host_table):
    geo = geo_data()
    india = [r for r in rows if r["v4"] or r["v6"]]
    fenced = sorted((r for r in india if geo.get(r["h"]) is False), key=lambda r: r["h"])
    unknown = sum(1 for r in india if r["h"] not in geo)
    probed = len(india) - unknown
    body = (f"<h1>Geofenced from Germany</h1>"
            f"<p>{len(fenced)} of {len(india)} India-reachable sites are unreachable from Berlin.</p>"
            f"<p><small>Probed from a Berlin server over IPv4 and IPv6, HTTPS and HTTP; a site counts as "
            f"unreachable only if all four probes got no response. {probed} probed so far, "
            f"{unknown} unknown (not yet probed) and excluded.</small></p>"
            + (host_table(fenced) if fenced else "<p>No geofenced sites found.</p>"))
    return page("meta/geofencing", "Geofenced from Germany · Pulse",
                f"{len(fenced)} Indian government sites reachable from India but not from Germany.", body)

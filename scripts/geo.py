# Geofencing page: sites reachable from India but not from Berlin (results-de/*/geo.json).
# Wire into build_site.py main() with two lines:
#   import geo                                          (top-level imports)
#   urls.append(geo.geo_page(rows, page, host_table))   (next to urls.append(about_page()))
import json
from html import escape
from pathlib import Path

root = Path(__file__).resolve().parent.parent


def geo_data():
    """Map host -> reachable-from-Berlin-over-IPv4 bool. IPv6 is ignored: the Berlin host has no IPv6 yet."""
    out = {}
    base = root / "results-de"
    for f in sorted(base.rglob("geo.json")):
        host = ".".join(reversed(f.parent.relative_to(base).parts))
        v4 = json.loads(f.read_text()).get("v4", {})
        out[host] = bool(v4.get("http") or v4.get("https"))
    return out


def geo_page(rows, page, host_table):
    geo = geo_data()
    india = [r for r in rows if r["v4"]]  # compare IPv4 to IPv4, since Berlin has no IPv6
    fenced = sorted((r for r in india if geo.get(r["h"]) is False), key=lambda r: r["h"])
    unknown = sum(1 for r in india if r["h"] not in geo)
    probed = len(india) - unknown
    body = (f"<h1>Geofenced from Germany</h1>"
            f"<p>{len(fenced)} of {len(india)} IPv4-reachable sites are unreachable from Berlin.</p>"
            f"<p><small>Probed from a Berlin server over IPv4, HTTPS and HTTP; a site counts as "
            f"unreachable only if neither answered. IPv6 from the Berlin host is not yet probed. {probed} probed so far, "
            f"{unknown} unknown (not yet probed) and excluded.</small></p>"
            + (host_table(fenced) if fenced else "<p>No geofenced sites found.</p>"))
    return page("meta/geofencing", "Geofenced from Germany · Pulse",
                f"{len(fenced)} Indian government sites reachable from India but not from Germany.", body)

# Geofencing page: sites reachable from India but from no outside vantage (results-*/*/geo.json).
# Wire into build_site.py main() with two lines:
#   import geo                                          (top-level imports)
#   urls.append(geo.geo_page(rows, page, host_table))   (next to urls.append(about_page()))
import json
from pathlib import Path

root = Path(__file__).resolve().parent.parent

# Outside-India vantage points, by results dir. IPv6 is ignored: neither host probes it.
VANTAGES = [("results-de", "Berlin"), ("results-gh", "GitHub-hosted (Azure)")]


def vantage_data(base):
    """Map host -> reachable-over-IPv4 bool for one vantage dir."""
    out = {}
    for f in sorted((root / base).rglob("geo.json")):
        host = ".".join(reversed(f.parent.relative_to(root / base).parts))
        v4 = json.loads(f.read_text()).get("v4", {})
        out[host] = bool(v4.get("http") or v4.get("https"))
    return out


def geo_page(rows, page, host_table):
    data = {base: vantage_data(base) for base, _ in VANTAGES}
    india = [r for r in rows if r["v4"]]  # compare IPv4 to IPv4; vantages have no IPv6

    def probes(r):
        return [data[b].get(r["h"]) for b, _ in VANTAGES if r["h"] in data[b]]

    # Fenced: India-reachable, probed by at least one vantage, reachable from none of them.
    fenced = sorted((r for r in india if probes(r) and not any(probes(r))),
                    key=lambda r: r["h"])
    counts = []
    for base, label in VANTAGES:
        d = data[base]
        seen = [r for r in india if r["h"] in d]
        miss = sum(1 for r in seen if not d[r["h"]])
        counts.append(f"<li>{label}: {miss} unreachable of {len(seen)} probed</li>")
    body = (f"<h1>Geofenced from outside India</h1>"
            f"<p>{len(fenced)} of {len(india)} IPv4-reachable sites answer from India but "
            f"from none of the outside vantage points that reached them.</p>"
            f"<ul>{''.join(counts)}</ul>"
            f"<p><small>Each vantage probes over IPv4, HTTPS and HTTP; a site counts as "
            f"unreachable from it only if neither answered. IPv6 is not probed. A site is listed "
            f"only when every vantage that probed it found it unreachable, so a lone datacenter-IP "
            f"block does not flag it. Sites no vantage has probed yet are excluded.</small></p>"
            + (host_table(fenced) if fenced else "<p>No geofenced sites found.</p>"))
    return page("meta/geofencing", "Geofenced from outside India · Pulse",
                f"{len(fenced)} Indian government sites reachable from India but not from abroad.", body)

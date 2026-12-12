"""Render static, crawlable HTML into public/ from results/ and domains/hosts.tsv (stdlib only)."""
import json
import os
import re
import shutil
from collections import defaultdict
from html import escape
from pathlib import Path

root = Path(__file__).resolve().parent.parent
out = root / "public"
base = os.environ.get("URL", "https://pulse.example.invalid").rstrip("/")
repo = "https://github.com/captn3m0/pulse"


def slug(s):
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")


def finding(r, prefix):
    return [t["finding"] for t in r["testssl"] if t["id"] == prefix or t["id"].startswith(prefix + " ")]


def ok(h):
    return bool(h) and (h["https"]["status"] > 0 or h["http"]["status"] > 0)


def summarise(r, meta):
    pqc = r.get("pqc") or {}
    kems = " ".join(finding(r, "FS_KEMs"))
    dmarc = (r["email"]["dmarc"] or [""])[0]
    m = re.search(r"\bp=([a-z]+)", dmarc, re.I)
    chain = finding(r, "intermediate_cert_chain") + finding(r, "cert_caIssuers")
    return {
        "h": r["host"], "n": meta.get("n", ""), "g": meta.get("g", "Other"),
        "v4": ok(r["http"]["v4"]), "v6": ok(r["http"]["v6"]), "aaaa": bool(r["dns"]["aaaa"]),
        "https": any((r["http"][f] or {}).get("https", {}).get("status", 0) > 0 for f in ("v4", "v6")),
        "tls13": any(f.startswith("offered") for f in finding(r, "TLS1_3")),
        "tls10": any(f.startswith("offered") for f in finding(r, "TLS1")),
        "pqc": bool(pqc.get("X25519MLKEM768")) or "MLKEM" in kems,
        "pqc_pref": bool(pqc.get("hrr_to_hybrid")) or "MLKEM" in (pqc.get("browser_offer") or ""),
        "kyber_draft": "Kyber" in kems,
        "emsign": sorted({x for c in chain for x in re.findall(r"emSign (?:ECC )?Root CA - [A-Z]\d", c)}),
        "hsts": any(f[:1].isdigit() for f in finding(r, "HSTS_time")),
        "dnssec": r["dns"]["dnssec"], "caa": bool(r["dns"]["caa"]),
        "mx": bool(r["email"]["mx"]), "spf": bool(r["email"]["spf"]),
        "dmarc": m.group(1).lower() if m else ("none" if dmarc else ""),
        "mta_sts": bool(r["email"]["mta_sts"]),
        "dkim_weak": [d["selector"] for d in r["email"]["dkim"] if d["type"] == "rsa" and (d["bits"] or 4096) < 2048],
    }


def rel(host):
    return "/".join(reversed(host.split(".")))


def load(d):
    rd = lambda n: json.loads((d / n).read_text())
    host = ".".join(reversed(d.relative_to(root / "results").parts))
    return {"host": host, "dns": rd("dns.json"), "http": rd("http.json"), "pqc": rd("pqc.json"), "email": rd("email.json"),
            "testssl": sorted((t for f in sorted(d.glob("tls-*.json")) for t in json.loads(f.read_text())), key=lambda t: t["id"])}


def mark(v):
    return '<td class="y">yes</td>' if v else '<td class="n">no</td>'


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
Raw data on <a href="{repo}">GitHub</a>. <a href="/#corrections">Report a correction</a>.</small></p></footer>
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


def stats(rows):
    live = [r for r in rows if r["v4"] or r["v6"]]
    d = len(live)
    return {
        "sites": len(rows), "live": d,
        "https": pct(sum(r["https"] for r in live), d), "tls13": pct(sum(r["tls13"] for r in live), d),
        "pqc": pct(sum(r["pqc"] for r in live), d), "v6": pct(sum(r["v6"] for r in live), d),
        "emsign": sum(bool(r["emsign"]) for r in rows), "dmarc": pct(sum(r["dmarc"] == "reject" for r in rows), len(rows)),
    }


STAT_HEAD = "<th>Sites</th><th>Reachable</th><th>HTTPS</th><th>TLS 1.3</th><th>PQC</th><th>IPv6</th><th>emSign</th><th>DMARC reject</th>"


def stat_cells(s):
    return "".join(f"<td>{s[k]}</td>" for k in ("sites", "live", "https", "tls13", "pqc", "v6", "emsign", "dmarc"))


def host_row(r):
    v6 = mark(r["v6"]) if r["aaaa"] else '<td class="m">no AAAA</td>'
    return (f'<tr><td><a href="/h/{r["h"]}/">{escape(r["h"])}</a><br><small>{escape(r["n"])}</small></td>'
            f'{mark(r["v4"])}{v6}{mark(r["tls13"])}{mark(r["pqc"])}{mark(r["pqc_pref"])}'
            f'<td>{escape(", ".join(r["emsign"]))}</td>{mark(r["hsts"])}'
            f'<td>{escape(r["dmarc"] or "–")}</td><td>{escape(", ".join(r["dkim_weak"]))}</td></tr>')


HOST_HEAD = ("<tr><th>Host</th><th>IPv4</th><th>IPv6</th><th>TLS 1.3</th><th>PQC</th><th>Prefers PQC</th>"
             "<th>emSign root</th><th>HSTS</th><th>DMARC</th><th>Weak DKIM</th></tr>")


def kv(rows):
    return "<dl>" + "".join(f"<dt>{escape(k)}</dt><dd>{v}</dd>" for k, v in rows) + "</dl>"


def host_page(raw, s):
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
    findings = "".join(f'<tr><td>{escape(t["id"])}</td><td>{escape(t["severity"])}</td><td>{escape(t["finding"])}</td></tr>'
                       for t in raw["testssl"])
    body = f"""<h1>{escape(h)}</h1>
<p>{escape(s["n"])} · <a href="/g/{slug(s["g"])}/">{escape(s["g"])}</a></p>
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
     ("Certificate chain", "<br>".join(escape(c) for c in finding(raw, "intermediate_cert_chain")) or "–"),
     ("emSign root", escape(", ".join(s["emsign"])) or "no")])}
<h2>Email</h2>
{kv([("Domain", escape(em["domain"])), ("MX", escape(", ".join(em["mx"])) or "none"), ("SPF", escape(" ".join(em["spf"])) or "none"),
     ("DMARC", escape(" ".join(em["dmarc"])) or "none"), ("MTA-STS", "yes" if em["mta_sts"] else "no"),
     ("TLS-RPT", "yes" if em["tls_rpt"] else "no"), ("DKIM (common selectors)", escape(dkim))])}
<h2>All testssl.sh findings</h2>
<p><a href="{repo}/tree/master/results/{rel(h)}">Raw JSON</a> ·
<a href="{repo}/commits/master/results/{rel(h)}">History</a></p>
<input type="search" data-filter="findings" placeholder="Filter findings">
<table id="findings"><thead><tr><th>Id</th><th>Severity</th><th>Finding</th></tr></thead><tbody>{findings}</tbody></table>"""
    desc = (f'{h}: TLS 1.3 {"yes" if s["tls13"] else "no"}, post-quantum key exchange {"yes" if s["pqc"] else "no"}, '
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
        rows.append(summarise(raw, meta.get(raw["host"], {})))
    (out / "data.json").write_text(json.dumps(rows, sort_keys=True, separators=(",", ":")))
    by = defaultdict(list)
    for r in rows:
        by[r["g"]].append(r)
    urls = []
    for g, rs in sorted(by.items()):
        body = (f"<h1>{escape(g)}</h1><table><thead><tr>{STAT_HEAD}</tr></thead><tbody><tr>{stat_cells(stats(rs))}</tr></tbody></table>"
                f'<input type="search" data-filter="hosts" placeholder="Filter sites"><table id="hosts"><thead>{HOST_HEAD}</thead><tbody>'
                + "".join(host_row(r) for r in sorted(rs, key=lambda r: r["h"])) + "</tbody></table>")
        urls.append(page(f"g/{slug(g)}", f"{g}: government website security · Pulse",
                         f"TLS 1.3, post-quantum, IPv6 and email security for {len(rs)} {g} websites.", body))
    for r in rows:
        urls.append(host_page(raws[r["h"]], r))
    total = stats(rows)
    groups = "".join(f'<tr><td><a href="/g/{slug(g)}/">{escape(g)}</a></td>{stat_cells(stats(rs))}</tr>'
                     for g, rs in sorted(by.items(), key=lambda x: -len(x[1])))
    body = f"""<h1>Pulse</h1>
<p>How Indian government websites do on TLS 1.3, post-quantum hybrid key exchange (X25519MLKEM768),
IPv6, eMudhra emSign certificate chains and email authentication. {total["sites"]} sites, {total["live"]} reachable;
percentages are of reachable sites. Each site is rescanned weekly from Bengaluru.</p>
<table><thead><tr><th></th>{STAT_HEAD}</tr></thead><tbody><tr><th>All</th>{stat_cells(total)}</tr></tbody></table>
<input type="search" data-filter="groups" placeholder="Filter groups">
<table id="groups"><thead><tr><th>Group</th>{STAT_HEAD}</tr></thead><tbody>{groups}</tbody></table>
<h2>Method</h2>
<p>Each site gets a <a href="https://testssl.sh/">testssl.sh</a> scan (protocols, certificates, key exchange, headers)
and four OpenSSL probes: X25519MLKEM768 only, SecP256r1MLKEM768 only, a browser-like offer, and a hybrid offer with only an
X25519 key share (a hybrid result there means the server prefers post-quantum and forced a HelloRetryRequest).
"Loads over IPv6" means an HTTP response over IPv6, not just an AAAA record. emSign G1 and G3 roots are flagged from the
served chain. DKIM is checked on common selectors only.</p>
<h2 id="corrections">Corrections</h2>
<form name="corrections" method="POST" data-netlify="true" netlify-honeypot="website" action="/thanks.html">
<p hidden><label>Leave empty <input name="website"></label></p>
<label>Host <input name="host" required></label>
<label>What is wrong (wrong group, missing site, not a government site) <textarea name="message" required></textarea></label>
<button type="submit">Send</button>
</form>"""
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

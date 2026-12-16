"""Server software that sites disclose in HTTP headers (testssl banners), and which of it is past end of life."""
import re
from collections import defaultdict
from datetime import date
from html import escape

from text import md, t

SKIP = re.compile(r"^(No |Server banner is empty|--|'OFF'|$)")
COMPONENT = re.compile(r"([A-Za-z][\w.+-]*)/v?(\d+(?:\.\d+)*[a-z]?)")
ASPNET = re.compile(r"X-AspNet-Version: (\d+(?:\.\d+)*)", re.I)
NAMES = {"microsoft-iis": "IIS", "php": "PHP", "openssl": "OpenSSL", "apache": "Apache httpd", "nginx": "nginx"}

PHP = {"5.2": "2011-01-06", "5.3": "2014-08-14", "5.4": "2015-09-03", "5.5": "2016-07-21", "5.6": "2018-12-31",
       "7.0": "2019-01-10", "7.1": "2019-12-01", "7.2": "2020-11-30", "7.3": "2021-12-06", "7.4": "2022-11-28",
       "8.0": "2023-11-26", "8.1": "2025-12-31", "8.2": "2026-12-31", "8.3": "2027-12-31", "8.4": "2028-12-31"}
IIS = {"6.0": ("2015-07-14", "Windows Server 2003"), "7.0": ("2020-01-14", "Windows Server 2008"),
       "7.5": ("2020-01-14", "Windows Server 2008 R2"), "8.0": ("2023-10-10", "Windows Server 2012"),
       "8.5": ("2023-10-10", "Windows Server 2012 R2")}
OPENSSL = {"0.9.8": "2015-12-31", "1.0.0": "2015-12-31", "1.0.1": "2016-12-31", "1.0.2": "2019-12-31",
           "1.1.0": "2019-09-11", "1.1.1": "2023-09-11"}
APACHE = {"1.3": "2010-02-03", "2.0": "2013-07-10", "2.2": "2017-07-11"}
NGINX = {"1.10": "2017-04-12", "1.12": "2018-04-17", "1.14": "2019-04-23", "1.16": "2020-04-21", "1.18": "2021-04-20"}
UBUNTU = {("apache", "2.4.7"): "14.04", ("apache", "2.4.18"): "16.04", ("apache", "2.4.29"): "18.04",
          ("apache", "2.4.41"): "20.04", ("nginx", "1.4.6"): "14.04", ("nginx", "1.10.3"): "16.04",
          ("nginx", "1.14.0"): "18.04"}
UBUNTU_EOL = {"14.04": "2019-04-30", "16.04": "2021-04-30", "18.04": "2023-05-31", "20.04": "2025-05-31"}
DEBIAN = {("apache", "2.4.10"): ("8", "2020-06-30"), ("apache", "2.4.25"): ("9", "2022-06-30"),
          ("apache", "2.4.38"): ("10", "2024-06-30"), ("nginx", "1.6.2"): ("8", "2020-06-30"),
          ("nginx", "1.10.3"): ("9", "2022-06-30"), ("nginx", "1.14.2"): ("10", "2024-06-30")}
EL = re.compile(r"Red Hat|Rocky|Alma|Oracle Linux|CentOS", re.I)


def banners(r):
    return [x["finding"] for x in r["testssl"]
            if x["id"].split(" ")[0] in ("banner_server", "banner_application") and not SKIP.match(x["finding"])]


def branch(name, ver):
    parts = re.findall(r"\d+", ver)
    return ".".join(parts[:3] if name.lower() == "openssl" and parts[:1] < ["3"] else parts[:2])


def components(r):
    """[(product, full version, branch)] named in the Server and X-Powered-By style headers."""
    out = set()
    for b in banners(r):
        for m in COMPONENT.finditer(b):
            name = NAMES.get(m.group(1).lower(), m.group(1))
            out.add((name, m.group(2), branch(m.group(1), m.group(2))))
        for m in ASPNET.finditer(b):
            out.add(("ASP.NET", m.group(1), branch("asp.net", m.group(1))))
    return sorted(out)


def _os(text, comps):
    """(name, end date) of an operating system release the banner pins down, or None."""
    full = {(n.split()[0].lower(), v) for n, v, _ in comps}
    if re.search(r"\(centos\)", text, re.I):
        return "CentOS Linux", "2024-06-30"
    if "(Amazon)" in text:
        return "Amazon Linux AMI", "2023-12-31"
    if "CentOS Stream" in text and re.search(r"OpenSSL/1\.", text):
        return "CentOS Stream 8", "2024-05-31"
    if EL.search(text) and ("apache", "2.4.6") in full:
        return "RHEL 7 family", "2024-06-30"
    for key, rel in UBUNTU.items():
        if "Ubuntu" in text and key in full:
            return f"Ubuntu {rel}", UBUNTU_EOL[rel]
    for key, (rel, end) in DEBIAN.items():
        if "Debian" in text and key in full:
            return f"Debian {rel}", end
    return None


def eol(r, today=None):
    """[(label, end date)] for disclosed software past its end of support, upstream or of the OS release."""
    today = today or date.today().isoformat()
    comps = components(r)
    text = " ".join(banners(r))
    el = bool(EL.search(text))
    found = {}
    for name, ver, br in comps:
        end = None
        if name == "PHP":
            # RHEL 9 still supports PHP 8.0 and 8.1, Ubuntu 22.04 PHP 8.1
            if not ((el and br in ("8.0", "8.1")) or (br == "8.1" and re.search(r"PHP/8\.1\.\d+-\S*ubuntu", text, re.I))):
                end = PHP.get(br) or ("2011-01-06" if br < "5.2" else None)
        elif name == "IIS" and br in IIS:
            end, why = IIS[br]
            name = f"IIS {br} ({why})"
        elif name == "OpenSSL" and not (el and br == "1.1.1"):
            end = OPENSSL.get(br)
        elif name == "Apache httpd":
            end = APACHE.get(br)
        elif name == "nginx" and "(" not in text.split("nginx/")[-1][:20]:
            minor = int(br.split(".")[1]) if br.startswith("1.") and br[2:].isdigit() else 99
            end = NGINX.get(f"1.{minor - minor % 2}") or ("2016-04-26" if minor < 10 else None)
        if end and end < today:
            found[name if name.startswith("IIS") else f"{name} {br}"] = end
    os_ = _os(text, comps)
    if os_ and os_[1] < today:
        found[os_[0]] = os_[1]
    return sorted(found.items(), key=lambda kv: kv[1])


def software_page(raws, rows, page, site_cell, details):
    by_host = {r["h"]: r for r in rows}
    groups = defaultdict(lambda: defaultdict(set))
    eols = {}
    for h, raw in raws.items():
        if h not in by_host:
            continue
        for name, _, br in components(raw):
            groups[name][br].add(h)
        for label, end in eol(raw):
            eols[label] = end
    disclosing = {h for g in groups.values() for hs in g.values() for h in hs}
    total = len(disclosing)

    def label(name, br):
        key = f"{name} {br}"
        end = eols.get(key) or next((e for k, e in eols.items() if k.startswith(f"IIS {br} ") and name == "IIS"), None)
        flag = f' <mark>{t("software.eol", date=end[:7])}</mark>' if end else ""
        return f"{escape(name)} {escape(br)}{flag}"
    body_rows = []
    for name, brs in sorted(groups.items(), key=lambda kv: -len(set().union(*kv[1].values()))):
        for br, hs in sorted(brs.items(), key=lambda kv: [int(x) if x.isdigit() else 0 for x in re.findall(r"\d+", kv[0])], reverse=True):
            items = "".join(f"<tr>{site_cell(by_host[h])}</tr>" for h in sorted(hs))
            body_rows.append(details(label(name, br), len(hs), total, items, "<th>Site</th>"))
    body = f"""<h1>{t("software.heading")}</h1>
{md("software.intro", sites=total, total=len(rows), products=len(groups))}
<p><a href="/check/eol-software/">{t("software.eol_link")}</a></p>
<input type="search" data-filter="software" placeholder="{t("software.filter")}">
<table id="software"><thead><tr><th>Software</th><th>Sites</th></tr></thead><tbody>{"".join(body_rows)}</tbody></table>"""
    return page("meta/software", t("software.title"), t("software.description"), body)

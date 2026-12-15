"""Fetch registration expiry for registrable domains outside gov.in and nic.in into results/<domain>/registration.json.

gov.in and nic.in are run by NIC and do not lapse; anything else can expire and be re-registered
by someone else. Uses the IANA RDAP bootstrap, and WHOIS (port 43) where a TLD has no RDAP
server or the RDAP lookup fails.
"""
import json
import re
import socket
import sys
import time
from datetime import datetime
from functools import lru_cache
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from checks import lapsed, registrable  # noqa: E402

root = Path(__file__).resolve().parent.parent
RES = root / "results"
UA = {"User-Agent": "pulse-rdap/1.0", "Accept": "application/rdap+json"}
NOT_FOUND = "not found"


def get(url):
    for attempt in range(3):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=30) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return NOT_FOUND
            time.sleep(5 * (attempt + 1))  # 429 and 5xx: back off
        except Exception:
            time.sleep(5 * (attempt + 1))
    return None


def whois_raw(server, query):
    try:
        with socket.create_connection((server, 43), timeout=20) as so:
            so.sendall(query.encode() + b"\r\n")
            buf = b""
            while chunk := so.recv(4096):
                buf += chunk
        return buf.decode("utf-8", "replace")
    except OSError:
        return ""


@lru_cache(maxsize=None)
def whois_server(tld):
    m = re.search(r"^whois:\s*(\S+)", whois_raw("whois.iana.org", tld), re.M)
    return m.group(1) if m else None


NO_MATCH = re.compile(r"^\s*(?:no match|not found|no data found|no entries found|status:\s*(?:free|available))|"
                      r"requested was not found|is available for registration", re.I | re.M)
STATUS = re.compile(r"^\s*(?:Domain )?Status:\s*([A-Za-z ]+?)(?:\s+https?://\S+)?\s*$", re.I | re.M)


def words(s):
    # EPP camelCase (redemptionPeriod) and RDAP words (redemption period) to one form.
    return re.sub(r"(?<=[a-z])(?=[A-Z])", " ", s.strip()).lower()


EXPIRY = re.compile(r"^\s*(?:Registry Expiry Date|Registrar Registration Expiration Date|Expiration Date|"
                    r"Expiry Date|Domain expires|Expires On|paid-till)\s*:\s*(.+)$", re.I | re.M)


def whois(d, rdap_404=False):
    srv = whois_server(d.rsplit(".", 1)[-1])
    text = whois_raw(srv, d) if srv else ""
    if text and (NO_MATCH.search(text) or (rdap_404 and not re.search(r"^\s*Domain Name:", text, re.I | re.M))):
        return {"registered": False, "via": "rdap" if rdap_404 else "whois"}
    m = EXPIRY.search(text)
    if not m:
        return None
    raw = m.group(1).strip()
    for fmt, n in (("%Y-%m-%d", 10), ("%d-%b-%Y", 11), ("%Y.%m.%d", 10), ("%d.%m.%Y", 10)):
        try:
            exp = datetime.strptime(raw[:n], fmt).strftime("%Y-%m-%d")
            break
        except ValueError:
            continue
    else:
        return None
    reg = re.search(r"^\s*Registrar(?: Name)?:\s*(.+)$", text, re.M | re.I)
    status = sorted({words(s) for s in STATUS.findall(text)})
    return {"expires": exp, "registrar": reg.group(1).strip() if reg else "", "status": status, "via": "whois"}


def dest(domain):
    return RES.joinpath(*reversed(domain.split("."))) / "registration.json"


def load():
    return {".".join(reversed(f.parent.relative_to(RES).parts)): json.loads(f.read_text()) for f in RES.rglob("registration.json")}


def history(v, o, today):
    """Carry the last registration of a deleted domain, and the date a lapsed one lapsed, over from the old answer o."""
    v = dict(v)
    if v.get("registered") is False:
        last = o.get("last_expires") or o.get("expires")
        v["last_expires"] = min(last, o["lapsed_since"]) if last and o.get("lapsed_since") else last
        v["last_registrar"] = o.get("registrar") or o.get("last_registrar")
    if lapsed(v, today):
        past = v.get("expires") if (v.get("expires") or "9999") < today else v.get("last_expires")
        v["lapsed_since"] = o.get("lapsed_since") or (past if past and past <= today else today)
    return {k: x for k, x in v.items() if x is not None}


def lapsable(domain):
    # gov.in and nic.in are NIC's; appspot.com names are Google App Engine apps, never registered at .com.
    return not domain.endswith((".gov.in", ".nic.in", ".appspot.com"))


def main():
    boot = get("https://data.iana.org/rdap/dns.json")
    if not isinstance(boot, dict):
        sys.exit("RDAP bootstrap unavailable")
    base = {tld: urls[0] for tlds, urls in boot["services"] for tld in tlds}
    hosts = [ln.split("\t")[0] for ln in (root / "domains/hosts.tsv").read_text().splitlines()[1:]]
    doms = sorted({registrable(h) for h in hosts if lapsable(registrable(h))})
    todo = [(d, base.get(d.rsplit(".", 1)[-1])) for d in doms]
    old = load()

    def one(item):
        d, url = item
        j = get(f"{url.rstrip('/')}/domain/{d}") if url else None
        time.sleep(0.5)
        if j == NOT_FOUND or not j:
            return d, whois(d, rdap_404=j == NOT_FOUND) or old.get(d)  # keep the last answer if both fail
        ev = {e.get("eventAction"): e.get("eventDate", "")[:10] for e in j.get("events", [])}
        reg = next((e.get("vcardArray", [None, []])[1] for e in j.get("entities", []) if "registrar" in e.get("roles", [])), [])
        name = next((v[3] for v in reg if v[0] == "fn"), "")
        if not ev.get("expiration"):
            return d, whois(d) or old.get(d)
        status = sorted({words(s) for s in j.get("status", [])})
        return d, {"expires": ev["expiration"], "registrar": name, "status": status, "via": "rdap"}

    with ThreadPoolExecutor(4) as ex:
        out = {d: v for d, v in ex.map(one, todo) if v}
    today = datetime.now().strftime("%Y-%m-%d")
    out = {d: history(v, old.get(d, {}), today) for d, v in out.items()}
    for d, v in out.items():
        f = dest(d)
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(json.dumps(v, indent=2, sort_keys=True) + "\n")
    for d in old.keys() - out.keys():
        dest(d).unlink()
    via = {k: sum(1 for v in out.values() if v.get("via") == k) for k in ("rdap", "whois")}
    gone = sum(1 for v in out.values() if v.get("registered") is False)
    print(f"{len(out)} of {len(todo)} domains answered, {gone} unregistered: {via}")


if __name__ == "__main__":
    main()

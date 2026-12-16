"""Pass/fail checks per host; signals.py turns them into good and bad signals."""
import re
from datetime import datetime, timezone

from software import eol

PASS, FAIL, NA, INFO = "pass", "fail", "n/a", "info"
# Browsers honour any max-age above 0; under a day it lapses between most visits, so it counts as missing.
HSTS_MIN = 86400


def human(secs):
    """Short duration: 5min, 2h, 12d, 6mo, 2y."""
    for unit, n in (("y", 31536000), ("mo", 2592000), ("d", 86400), ("h", 3600), ("min", 60)):
        if secs >= n:
            return f"{secs // n}{unit}"
    return f"{secs}s"


# Public suffixes present in our data; the registrable domain is one label below one of these.
PUBLIC_SUFFIXES = {
    "in", "gov.in", "nic.in", "ac.in", "co.in", "org.in", "res.in", "edu.in",
    "net.in", "mil.in", "gen.in", "firm.in", "ind.in",
    "com", "org", "net", "edu", "info", "aero", "ac", "pk", "xn--h2brj9c", "appspot.com",
}  # keep in sync with psl in scan-host.sh


LAPSED = {"redemption period", "pending delete", "pending restore"}
HOLD = {"client hold", "server hold"}


def lapsed(e, today):
    """True when registration data e (from rdap.py) shows the domain unregistered, past expiry or in redemption."""
    return e.get("registered") is False or bool(set(e.get("status", [])) & LAPSED) or (e.get("expires") or "9999") < today


def registrable(host):
    labels = host.split(".")
    for i in range(len(labels)):
        if ".".join(labels[i:]) in PUBLIC_SUFFIXES:
            return ".".join(labels[max(i - 1, 0):])
    return host


TLS_PROTOS = ("SSLv2", "SSLv3", "TLS1", "TLS1_1", "TLS1_2", "TLS1_3")


def served_tls(r):
    """True if testssl saw any TLS/SSL protocol offered, regardless of cert validity or curl's ciphers."""
    return any(t["finding"].startswith("offered") for t in r["testssl"] if t["id"] in TLS_PROTOS)


def items(r, prefix):
    return [t for t in r["testssl"] if t["id"] == prefix or t["id"].startswith(prefix + " ")]


def offered(r, prefix):
    return any(t["finding"].startswith("offered") for t in items(r, prefix))


STORES = ("Mozilla", "Microsoft", "Linux", "Apple", "Java")
WHY = {"chain incomplete": "server does not send its intermediate certificate",
       "self signed": "self-signed certificate", "self signed CA in chain": "chains to a private CA"}


def _ago(stamp, now):
    try:
        days = (now - datetime.strptime(stamp, "%Y-%m-%d %H:%M").replace(tzinfo=timezone.utc)).days
    except ValueError:
        return None
    return days if days >= 0 else None


def cert_days_left(r, now=None):
    """Days until the soonest served leaf certificate expires, or None."""
    now = now or datetime.now(timezone.utc)
    left = []
    for t in items(r, "cert_notAfter"):
        try:
            left.append((datetime.strptime(t["finding"], "%Y-%m-%d %H:%M").replace(tzinfo=timezone.utc) - now).days)
        except ValueError:
            pass
    return min(left) if left else None


SHORT_LIVED = 10


def _leaf_certs(r):
    """(notAfter item, lifetime in days or None) per served leaf certificate."""
    when = lambda t: datetime.strptime(t["finding"], "%Y-%m-%d %H:%M")
    start = {t["id"].replace("cert_notBefore", ""): t for t in items(r, "cert_notBefore")}
    for t in items(r, "cert_notAfter"):
        b = start.get(t["id"].replace("cert_notAfter", ""))
        try:
            yield t, (when(t) - when(b)).days if b else None
        except ValueError:
            yield t, None


def cert_expiring(r, now=None):
    """Days left on a leaf certificate expiring within 7 days, or None.

    Certificates living SHORT_LIVED days or less (6-day ACME certificates) are skipped: a snapshot days old
    cannot tell whether they were renewed since.
    """
    now = now or datetime.now(timezone.utc)
    due = []
    for t, life in _leaf_certs(r):
        try:
            left = (datetime.strptime(t["finding"], "%Y-%m-%d %H:%M").replace(tzinfo=timezone.utc) - now).days
        except ValueError:
            continue
        if 0 <= left <= 7 and not (life is not None and life <= SHORT_LIVED):
            due.append(left)
    return min(due) if due else None


def cert_problem(r, now=None):
    """'' if browsers accept the certificate, else 'expired ...', 'untrusted: ...', 'hostname mismatch' or 'weak: ...'."""
    return "; ".join([p for p in [_cert_rejected(r, now)] if p] + cert_weak(r))


def _cert_rejected(r, now=None):
    now = now or datetime.now(timezone.utc)
    for t, life in _leaf_certs(r):
        d = _ago(t["finding"], now)
        if d is not None and not (life is not None and life <= SHORT_LIVED):
            return f"expired {d} days ago ({t['finding'][:10]})"
    for t in items(r, "intermediate_cert_notAfter"):
        d = _ago(t["finding"], now)
        if d is not None:
            return f"expired: intermediate certificate expired {d} days ago ({t['finding'][:10]})"
    for t in items(r, "cert_chain_of_trust"):
        f = t["finding"]
        if t["severity"] in ("OK", "INFO"):
            continue
        m = re.match(r"failed \((.+?)\)", f)
        if m:
            return "untrusted: " + WHY.get(m.group(1), m.group(1))
        # "Some certificate trust checks failed -> Java (x) , OK -> Mozilla ..." names the stores per side.
        failed = [st for st in STORES if re.search(rf"{st} \(", f.split("OK ->")[0])]
        if set(failed) - {"Java"}:
            why = re.search(r"\(([^)]+)\)", f)
            ok = [st for st in STORES if st not in failed]
            return (f"untrusted by {', '.join(failed)}" + (f" ({WHY.get(why.group(1), why.group(1))})" if why else "")
                    + (f"; trusted by {', '.join(ok)}" if ok else ""))
    if any(t["severity"] in ("HIGH", "CRITICAL") for t in items(r, "cert_trust")):
        return "hostname mismatch: certificate does not name this host"
    return ""


def cert_weak(r):
    """Leaf certificate weaknesses browsers reject: short RSA keys, SHA-1, lifetimes over 398 days."""
    out = [f"weak: RSA {m.group(1)}-bit key" for t in items(r, "cert_keySize")
           for m in [re.match(r"RSA (\d+) bits", t["finding"])] if m and int(m.group(1)) < 2048]
    out += ["weak: SHA-1 signature" for t in items(r, "cert_signatureAlgorithm") if t["finding"].startswith("SHA1")]
    out += [f"weak: valid {m.group(1)} days, over the 398-day limit" for t in items(r, "cert_extlifeSpan")
            for m in [re.match(r"(\d+)", t["finding"])] if m and int(m.group(1)) > 398 and t["severity"] not in ("OK", "INFO")]
    return sorted(set(out))


SPF_TERM = re.compile(r"[-~?+]?(all|include:\S+|a|a[:/]\S+|mx|mx[:/]\S+|ip4:\S+|ip6:\S+|exists:\S+|ptr|ptr:\S+)$|(redirect|exp)=\S+$")


def spf_problem(txts):
    """'' if the SPF record works, else 'missing ...' or 'broken: <why>'."""
    recs = [t for t in txts if t.lower().split()[:1] == ["v=spf1"]]
    if not recs:
        return "missing: no SPF record"
    if len(recs) > 1:
        return f"broken: {len(recs)} SPF records, which receivers treat as an error"
    terms = recs[0].lower().split()[1:]
    junk = [t for t in terms if not SPF_TERM.match(t)]
    if junk:
        return f"broken: unknown term {junk[0]!r}, so the whole record is an error"
    if "+all" in terms or "all" in terms:
        return "broken: +all lets any server send as the domain"
    if "?all" in terms:
        return "broken: ?all is neutral, so it rejects no one"
    if not any(t.lstrip("-~?+") == "all" or t.startswith("redirect=") for t in terms):
        return "broken: no all or redirect, so other senders are not rejected"
    wide = [t for t in terms if (m := re.match(r"[-~?+]?ip4:[\d.]+/(\d+)$", t)) and int(m.group(1)) < 16]
    if wide:
        return f"broken: {wide[0]} authorizes a huge address range"
    return ""


def evaluate(r, s):
    """Return {check id: (status, detail)} for raw results r and summary s."""
    # s["https"] now means "serves TLS" (from testssl), so a bad cert or RC4-only server
    # is still evaluated for cert, cipher and protocol checks instead of collapsing to n/a.
    https = s["https"]
    tls = https
    c = {}
    c["https"] = (PASS, "") if https else (FAIL, "no HTTPS response")
    http = [x["http"] for x in (r["http"]["v4"], r["http"]["v6"]) if x]
    if not https:
        c["redirect"] = (NA, "")
    elif any(h["status"] in (301, 302, 307, 308) and (h["redirect"] or "").startswith("https://") for h in http):
        c["redirect"] = (PASS, "")
    elif all(h["status"] == 0 for h in http):
        c["redirect"] = (PASS, "port 80 closed")
    else:
        c["redirect"] = (FAIL, "plain HTTP is served without a redirect")
    if not tls:
        for k in ("cert", "tls13", "legacy", "ciphers", "pqc", "pqc_pref", "emsign", "hsts", "testssl"):
            c[k] = (NA, "no TLS scan")
    else:
        bad = cert_problem(r)
        c["cert"] = (FAIL, bad) if bad else (PASS, "")
        c["tls13"] = (PASS, "") if s["tls13"] else (FAIL, "")
        old = [n for k, n in (("SSLv2", "SSLv2"), ("SSLv3", "SSLv3"), ("TLS1", "TLS 1.0"), ("TLS1_1", "TLS 1.1")) if offered(r, k)]
        c["legacy"] = (FAIL, ", ".join(old) + " offered") if old else (PASS, "")
        if not any(t["id"].startswith("cipherlist_") for t in r["testssl"]):
            c["ciphers"] = (NA, "no cipher-list scan")
        else:
            # Follow testssl's own severity so new weak categories are caught without a hardcoded list:
            # NULL/anon/export are CRITICAL and DES/RC4/64-bit HIGH, while 3DES and plain CBC stay MEDIUM/LOW.
            broken = sorted({t["id"][len("cipherlist_"):] for t in r["testssl"]
                             if t["id"].startswith("cipherlist_") and t["severity"] in ("HIGH", "CRITICAL")})
            c["ciphers"] = (FAIL, ", ".join(broken)) if broken else (PASS, "")
        c["pqc"] = (PASS, "X25519MLKEM768") if s["pqc"] else (FAIL, "classical key agreement only")
        c["pqc_pref"] = (INFO, "yes, forces hybrid when the client ranks X25519 first" if s["pqc_pref"] else "no, follows the client's order" if s["pqc"] else "no post-quantum support")
        c["emsign"] = (FAIL, ", ".join(s["emsign"])) if s["emsign"] else (PASS, "")
        secs = [int(m.group(1)) for t in items(r, "HSTS_time") for m in [re.search(r"=(\d+) seconds", t["finding"])] if m]
        bad_age = any("not a number" in t["finding"] for t in items(r, "HSTS_time"))
        if secs:
            c["hsts"] = (PASS if max(secs) >= HSTS_MIN else FAIL, f"max-age={max(secs)} ({human(max(secs))})")
        else:
            c["hsts"] = (FAIL, "max-age is not a number, so browsers ignore it" if bad_age else "not sent")
        bad = sorted({t["id"].split(" ")[0] for t in r["testssl"] if t["severity"] in ("HIGH", "CRITICAL")})
        c["testssl"] = (FAIL, ", ".join(bad)) if bad else (PASS, "")
    old = eol(r)
    c["eol"] = (FAIL, ", ".join(f"{n} (since {d[:7]})" for n, d in old)) if old else (PASS, "")
    if not s["aaaa"]:
        c["ipv6"] = (FAIL, "no AAAA record")
    else:
        c["ipv6"] = (PASS, "") if s["v6"] else (FAIL, "AAAA record but no response over IPv6")
    c["dnssec"] = (PASS, "") if s["dnssec"] else (FAIL, "")
    c["caa"] = (PASS, "") if s["caa"] else (FAIL, "")
    if not s["mx"]:
        # No MX: the domain receives no mail, so email checks do not apply.
        for k in ("spf", "dmarc", "dkim", "mta_sts"):
            c[k] = (NA, "no MX")
    else:
        bad = spf_problem(r["email"]["spf"])
        c["spf"] = (FAIL, bad) if bad else (PASS, "")
        d = s["dmarc"]
        c["dmarc"] = (PASS, "") if d == "reject" else (FAIL, f"p={d}" if d else "missing")
        keys = r["email"]["dkim"]
        c["dkim"] = (FAIL, ", ".join(s["dkim_weak"])) if s["dkim_weak"] else (PASS, "") if keys else (NA, "no key on common selectors")
        c["mta_sts"] = (PASS, "") if s["mta_sts"] else (FAIL, "")
    return c

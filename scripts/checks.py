"""Pass/warn/fail checks and a 0-100 score for one host, derived from its raw results at build time."""
import re

PASS, WARN, FAIL, NA = "pass", "warn", "fail", "n/a"
CREDIT = {PASS: 1.0, WARN: 0.5, FAIL: 0.0}
HSTS_MIN = 15552000

CHECKS = [
    ("https", "Serves HTTPS", 3, "Without HTTPS, anyone on the network path can read or change the page."),
    ("redirect", "Redirects HTTP to HTTPS", 1, "Someone typing the bare domain should still land on HTTPS."),
    ("cert", "Trusted, unexpired certificate", 3, "Browsers block or warn on an untrusted or expired certificate."),
    ("tls13", "Offers TLS 1.3", 2, "TLS 1.3 drops weak options, and post-quantum key exchange needs it."),
    ("legacy", "No SSL, TLS 1.0 or TLS 1.1", 2, "These versions are deprecated (RFC 8996)."),
    ("pqc", "Post-quantum key exchange", 2, "X25519MLKEM768 keeps recorded traffic safe from later quantum decryption."),
    ("pqc_pref", "Prefers post-quantum", 1, "The server picks the hybrid group even when the client leads with X25519."),
    ("emsign", "No emSign G1 or G3 root", 2, "eMudhra's emSign G1 and G3 roots are being dropped from trust stores."),
    ("hsts", "HSTS for 6 months or more", 1, "HSTS stops downgrades to plain HTTP on later visits."),
    ("testssl", "No high or critical testssl.sh findings", 2, "testssl.sh rates these as serious weaknesses."),
    ("ipv6", "Loads over IPv6", 1, "IPv6-only and mobile networks need it; a broken AAAA record is worse than none."),
    ("dnssec", "DNSSEC", 1, "Signed DNS stops forged answers."),
    ("caa", "CAA record", 1, "CAA limits which certificate authorities may issue for the domain."),
    ("spf", "SPF record", 1, "SPF lists the servers allowed to send mail as the domain."),
    ("dmarc", "DMARC policy is reject", 2, "DMARC reject stops others sending mail that claims to be from the domain."),
    ("dkim", "No weak DKIM keys", 1, "RSA keys under 2048 bits can be factored and used to forge mail."),
    ("mta_sts", "MTA-STS", 1, "MTA-STS makes other mail servers require TLS when delivering here."),
]


def items(r, prefix):
    return [t for t in r["testssl"] if t["id"] == prefix or t["id"].startswith(prefix + " ")]


def offered(r, prefix):
    return any(t["finding"].startswith("offered") for t in items(r, prefix))


def evaluate(r, s):
    """Return {check id: (status, detail)} for raw results r and summary s."""
    https = s["https"]
    tls = https and bool(items(r, "TLS1_3"))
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
        c["redirect"] = (WARN, "plain HTTP is served without a redirect")
    if not tls:
        for k in ("cert", "tls13", "legacy", "pqc", "pqc_pref", "emsign", "hsts", "testssl"):
            c[k] = (NA, "no TLS scan")
    else:
        trust = [t["severity"] for t in items(r, "cert_chain_of_trust")]
        expiry = [t["severity"] for t in items(r, "cert_notAfter")]
        if any(v not in ("OK", "INFO") for v in trust):
            c["cert"] = (FAIL, "chain of trust fails")
        elif "CRITICAL" in expiry:
            c["cert"] = (FAIL, "expired")
        elif "HIGH" in expiry:
            c["cert"] = (WARN, "expires very soon")
        else:
            c["cert"] = (PASS, "")
        c["tls13"] = (PASS, "") if s["tls13"] else (FAIL, "")
        old = [n for k, n in (("SSLv2", "SSLv2"), ("SSLv3", "SSLv3"), ("TLS1", "TLS 1.0"), ("TLS1_1", "TLS 1.1")) if offered(r, k)]
        c["legacy"] = (FAIL, ", ".join(old) + " offered") if old else (PASS, "")
        c["pqc"] = (PASS, "X25519MLKEM768") if s["pqc"] else (FAIL, "classical key exchange only")
        c["pqc_pref"] = (PASS, "") if s["pqc_pref"] else (WARN, "chooses X25519 when offered") if s["pqc"] else (NA, "")
        c["emsign"] = (FAIL, ", ".join(s["emsign"])) if s["emsign"] else (PASS, "")
        secs = [int(m.group(1)) for t in items(r, "HSTS_time") for m in [re.search(r"=(\d+) seconds", t["finding"])] if m]
        c["hsts"] = (PASS, "") if secs and max(secs) >= HSTS_MIN else (WARN, "max-age under 6 months") if secs else (FAIL, "not set")
        bad = sorted({t["id"].split(" ")[0] for t in r["testssl"] if t["severity"] in ("HIGH", "CRITICAL")})
        c["testssl"] = (FAIL, ", ".join(bad)) if bad else (PASS, "")
    if not s["aaaa"]:
        c["ipv6"] = (WARN, "no AAAA record")
    else:
        c["ipv6"] = (PASS, "") if s["v6"] else (FAIL, "AAAA record but no response over IPv6")
    c["dnssec"] = (PASS, "") if s["dnssec"] else (WARN, "")
    c["caa"] = (PASS, "") if s["caa"] else (WARN, "")
    spf = " ".join(r["email"]["spf"])
    c["spf"] = (FAIL, "+all allows anyone") if "+all" in spf else (PASS, "") if spf else (FAIL, "missing")
    d = s["dmarc"]
    c["dmarc"] = (PASS, "") if d == "reject" else (WARN, "p=quarantine") if d == "quarantine" else (FAIL, f"p={d}" if d else "missing")
    keys = r["email"]["dkim"]
    c["dkim"] = (FAIL, ", ".join(s["dkim_weak"])) if s["dkim_weak"] else (PASS, "") if keys else (NA, "no key on common selectors")
    c["mta_sts"] = (NA, "no MX") if not s["mx"] else (PASS, "") if s["mta_sts"] else (WARN, "")
    return c


def score(c):
    """Weighted share of credit over applicable checks, or None if nothing applies."""
    weights = {k: w for k, _, w, _ in CHECKS}
    got = [(CREDIT[st], weights[k]) for k, (st, _) in c.items() if st != NA]
    total = sum(w for _, w in got)
    return round(100 * sum(v * w for v, w in got) / total) if total else None

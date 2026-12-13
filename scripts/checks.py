"""Pass/fail checks per host, grouped into categories a site passes only if every check in it passes."""
import re

PASS, FAIL, NA, INFO = "pass", "fail", "n/a", "info"
HSTS_MIN = 15552000
CATEGORIES = ["HTTPS", "Modern", "Email", "DNS"]

CHECKS = [
    ("https", "Serves HTTPS", "HTTPS", "Without HTTPS, anyone on the network path can read or change the page."),
    ("redirect", "Redirects HTTP to HTTPS", "HTTPS", "Someone typing the bare domain should still land on HTTPS."),
    ("cert", "Trusted, unexpired certificate", "HTTPS", "Browsers block or warn on an untrusted or expired certificate."),
    ("tls13", "Offers TLS 1.3", "Modern", "TLS 1.3 drops weak options, and post-quantum key exchange needs it."),
    ("legacy", "No SSL, TLS 1.0 or TLS 1.1", "HTTPS", "These versions are deprecated (RFC 8996)."),
    ("ciphers", "No broken cipher suites", "HTTPS", "NULL, anonymous, export, DES and RC4 are broken; 3DES and plain CBC are only weak, so they do not fail."),
    ("pqc", "Post-quantum key exchange", "Modern", "X25519MLKEM768 keeps recorded traffic safe from later quantum decryption."),
    ("pqc_pref", "Prefers post-quantum", "Info", "The server picks the hybrid group even when the client leads with X25519."),
    ("emsign", "No emSign G1 or G3 root", "HTTPS", "eMudhra's emSign G1 and G3 roots are being dropped from trust stores."),
    ("hsts", "HSTS for 6 months or more", "HTTPS", "HSTS stops downgrades to plain HTTP on later visits."),
    ("testssl", "No high or critical testssl.sh findings", "HTTPS", "testssl.sh rates these as serious weaknesses."),
    ("ipv6", "Loads over IPv6", "Modern", "IPv6-only and mobile networks need it; a broken AAAA record is worse than none."),
    ("dnssec", "DNSSEC", "DNS", "Signed DNS stops forged answers."),
    ("caa", "CAA record", "DNS", "CAA limits which certificate authorities may issue for the domain."),
    ("spf", "SPF record", "Email", "SPF lists the servers allowed to send mail as the domain."),
    ("dmarc", "DMARC policy is reject", "Email", "DMARC reject stops others sending mail that claims to be from the domain."),
    ("dkim", "No weak DKIM keys", "Email", "RSA keys under 2048 bits can be factored and used to forge mail."),
    ("mta_sts", "MTA-STS", "Email", "MTA-STS makes other mail servers require TLS when delivering here."),
]


TLS_PROTOS = ("SSLv2", "SSLv3", "TLS1", "TLS1_1", "TLS1_2", "TLS1_3")


def served_tls(r):
    """True if testssl saw any TLS/SSL protocol offered, regardless of cert validity or curl's ciphers."""
    return any(t["finding"].startswith("offered") for t in r["testssl"] if t["id"] in TLS_PROTOS)


def items(r, prefix):
    return [t for t in r["testssl"] if t["id"] == prefix or t["id"].startswith(prefix + " ")]


def offered(r, prefix):
    return any(t["finding"].startswith("offered") for t in items(r, prefix))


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
        trust = [t["severity"] for t in items(r, "cert_chain_of_trust")]
        match = [t["severity"] for t in items(r, "cert_trust")]
        expiry = [t["severity"] for t in items(r, "cert_notAfter")]
        if any(v not in ("OK", "INFO") for v in trust):
            c["cert"] = (FAIL, "chain of trust fails")
        elif any(v in ("HIGH", "CRITICAL") for v in match):
            c["cert"] = (FAIL, "hostname mismatch")
        elif "CRITICAL" in expiry:
            c["cert"] = (FAIL, "expired")
        else:
            c["cert"] = (PASS, "")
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
        c["pqc"] = (PASS, "X25519MLKEM768") if s["pqc"] else (FAIL, "classical key exchange only")
        c["pqc_pref"] = (INFO, "yes, forces a retry to hybrid" if s["pqc_pref"] else "no, chooses X25519 when offered" if s["pqc"] else "no post-quantum support")
        c["emsign"] = (FAIL, ", ".join(s["emsign"])) if s["emsign"] else (PASS, "")
        secs = [int(m.group(1)) for t in items(r, "HSTS_time") for m in [re.search(r"=(\d+) seconds", t["finding"])] if m]
        c["hsts"] = (PASS, "") if secs and max(secs) >= HSTS_MIN else (FAIL, "max-age under 6 months") if secs else (FAIL, "not set")
        bad = sorted({t["id"].split(" ")[0] for t in r["testssl"] if t["severity"] in ("HIGH", "CRITICAL")})
        c["testssl"] = (FAIL, ", ".join(bad)) if bad else (PASS, "")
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
        spf = " ".join(r["email"]["spf"])
        c["spf"] = (FAIL, "+all allows anyone") if "+all" in spf else (PASS, "") if spf else (FAIL, "missing")
        d = s["dmarc"]
        c["dmarc"] = (PASS, "") if d == "reject" else (FAIL, f"p={d}" if d else "missing")
        keys = r["email"]["dkim"]
        c["dkim"] = (FAIL, ", ".join(s["dkim_weak"])) if s["dkim_weak"] else (PASS, "") if keys else (NA, "no key on common selectors")
        c["mta_sts"] = (PASS, "") if s["mta_sts"] else (FAIL, "")
    return c


def verdict(c):
    """{category: pass, fail or n/a}: a category passes only if all its applicable checks pass."""
    out = {}
    for cat in CATEGORIES:
        sts = [c[k][0] for k, _, kc, _ in CHECKS if kc == cat and c[k][0] != NA]
        out[cat] = NA if not sts else PASS if all(x == PASS for x in sts) else FAIL
    return out

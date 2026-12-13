"""Good and bad signals per site: one list drives badges, home cards, /check/ pages and the about page."""
from collections import namedtuple
from html import escape

from checks import FAIL, NA, human

# slug, badge (str or r->str, None hides it from badges), label, note (verb phrase), good,
# universe, member(r), why, card (home card), href (page the badge links to).
Signal = namedtuple("Signal", "slug badge label note good universe member why card href",
                    defaults=(True, None))

UNIVERSE = {
    "all": lambda r: True,
    "live": lambda r: r["v4"] or r["v6"],
    "tls": lambda r: r["https"],
    "v4aaaa": lambda r: r["v4"] and r["aaaa"],
    "mail": lambda r: r["checks"]["spf"] != NA,
    "dkim": lambda r: r["checks"]["dkim"] != NA,
}

# CAA identity domains each CA operator issues under (brands included), to match a domain's CAA.
ORG_CAA = {
    "Let's Encrypt": {"letsencrypt.org"},
    "DigiCert": {"digicert.com", "geotrust.com", "thawte.com", "rapidssl.com", "digicert.ne.jp"},
    "Sectigo": {"sectigo.com", "comodoca.com", "trust-provider.com", "usertrust.com"},
    "GlobalSign": {"globalsign.com"}, "GoDaddy": {"godaddy.com", "starfieldtech.com"},
    "Entrust": {"entrust.net", "affirmtrust.com"}, "SSL.com": {"ssl.com"},
    "Google Trust Services": {"pki.goog", "google.com"},
    "Amazon": {"amazon.com", "amazontrust.com", "amazonaws.com", "awstrust.com"},
    "eMudhra": {"emsign.com", "emudhra.com"}, "ZeroSSL": {"zerossl.com", "sectigo.com"},
}


def caa_violation(r):
    if not r["https"] or not r["caa_list"]:
        return False
    authorized = {c for c in r["caa_list"] if c != ";"}
    if not authorized:
        return True  # CAA says no CA may issue, yet a certificate is served
    issuer = ORG_CAA.get(r["ca_org"])
    return issuer is not None and issuer.isdisjoint(authorized)


# Tiered badges return [(level, text, title)]; each level is a darker green segment.
def _hsts_badge(r):
    t = [(1, f"HSTS {human(r['hsts_secs'])}" if r["hsts_secs"] else "HSTS", "Sends an HSTS header")]
    if r["hsts_preload"]:
        t.append((2, "preload", "Header carries the preload directive"))
    if r["preloaded"]:
        t.append((3, "in Chrome", "On Chrome's HSTS preload list, so HTTPS-only from the first visit"))
    return t


def _pqc_badge(r):
    t = [(1, "PQC", "Offers X25519MLKEM768")]
    if "MLKEM" in r["pq_browser"]:
        t.append((2, "default", "A browser-like offer ends up on the hybrid group"))
    if r["pq_hrr"]:
        t.append((3, "preferred", "Forces a retry to hybrid even when the client leads with X25519"))
    return t


def _no_hsts_badge(r):
    return f"HSTS only {human(r['hsts_secs'])}" if r["hsts_secs"] else "No HSTS"


def _cert_badge(r):
    d = r["detail"]["cert"]
    return "Expired cert" if d.startswith("expired") else "Wrong-host cert" if d.startswith("hostname") else "Untrusted cert"


def _dmarc_badge(r):
    return "DMARC p=none" if r["dmarc"] == "none" else "No DMARC"


GOOD = [
    Signal("pqc", _pqc_badge, "Post-quantum key exchange", "offer X25519MLKEM768", True, "tls",
           lambda r: r["pqc"], "X25519MLKEM768 keeps recorded traffic safe from later quantum decryption."),
    Signal("hsts", _hsts_badge, "HSTS", "send HSTS with a max-age of a day or more", True, "tls",
           lambda r: r["hsts_secs"] >= 86400 or r["preloaded"], "HSTS stops downgrades to plain HTTP on later visits."),
    Signal("dnssec", "DNSSEC", "DNSSEC", "sign their DNS with DNSSEC", True, "live",
           lambda r: r["dnssec"], "Signed DNS stops forged answers."),
    Signal("caa", "CAA", "CAA record", "are covered by a CAA record, their own or a parent's", True, "live",
           lambda r: r["caa"], "CAA limits which certificate authorities may issue for the domain."),
    Signal("ipv6", "IPv6", "Loads over IPv6", "answer over IPv6", True, "live",
           lambda r: r["v6"], "IPv6-only and mobile networks need it."),
    Signal("tls13", "TLS 1.3", "TLS 1.3", "offer TLS 1.3", True, "tls",
           lambda r: r["tls13"], "TLS 1.3 drops weak options, and post-quantum key exchange needs it."),
    Signal("prefers-pqc", None, "Prefer post-quantum", "pick the hybrid group first", True, "tls",
           lambda r: r["pqc_pref"], "The server picks the hybrid group even when the client leads with X25519."),
    Signal("hsts-preload", None, "HSTS preload", "send HSTS with the preload directive", True, "tls",
           lambda r: r["hsts_preload"], "Preloaded sites are HTTPS-only in browsers from the first visit."),
]

BAD = [
    Signal("no-https", "No HTTPS", "No HTTPS", "answer only over plain HTTP", False, "live",
           lambda r: not r["https"], "Without HTTPS, anyone on the network path can read or change the page."),
    Signal("cert-problems", _cert_badge, "Certificate problems",
           "serve an expired, untrusted or mismatched certificate", False, "tls",
           lambda r: r["checks"]["cert"] == FAIL, "Browsers block or warn on an untrusted or expired certificate."),
    Signal("domain-expiring", lambda r: f"Domain expires in {r['domain_days']}d" if r["domain_days"] >= 0
           else "Domain expired", "Domain expiring",
           "sit on a registered domain outside gov.in and nic.in that expires within 7 days, or has expired",
           False, "all", lambda r: r["domain_days"] is not None and r["domain_days"] <= 7,
           "A lapsed domain can be re-registered by anyone, who then controls the site and its mail."),
    Signal("cert-expiring", lambda r: f"Cert expires in {r['cert_days']}d" if r["cert_days"] else "Cert expires today",
           "Certificate expiring", "serve a certificate that expires within 7 days", False, "tls",
           lambda r: r["cert_days"] is not None and 0 <= r["cert_days"] <= 7,
           "Unless it is renewed in time, browsers will block the site."),
    Signal("legacy-tls", "Legacy TLS", "Legacy TLS offered", "offer SSL, TLS 1.0 or TLS 1.1", False, "tls",
           lambda r: r["checks"]["legacy"] == FAIL, "These versions are deprecated (RFC 8996)."),
    Signal("broken-ciphers", "Broken ciphers", "Broken cipher suites", "offer NULL, export, DES or RC4 ciphers",
           False, "tls", lambda r: r["checks"]["ciphers"] == FAIL,
           "NULL, anonymous, export, DES and RC4 are broken; 3DES and plain CBC are only weak."),
    Signal("no-pqc", "No PQC", "No post-quantum", "offer only classical key exchange", False, "tls",
           lambda r: not r["pqc"], "Traffic recorded today can be decrypted once quantum computers arrive.",
           False, "/check/pqc/#classical"),
    Signal("emsign", "eMudhra root", "eMudhra emSign roots", "chain to an emSign G1 or G3 root", False, "tls",
           lambda r: bool(r["emsign"]), "eMudhra's emSign G1 and G3 roots are being dropped from trust stores."),
    Signal("p256-root", "P-256 CA", "ECDSA P-256 CA in chain",
           "chain through a CA key on ECDSA P-256, which Chrome stops trusting on 15 Mar 2027", False, "tls",
           lambda r: bool(r["p256_cas"]), "Chrome stops trusting CA keys on ECDSA P-256 on 15 March 2027."),
    Signal("caa-mismatch", "CAA mismatch", "CAA mismatch",
           "serve a certificate from a CA their CAA record does not authorize", False, "tls", caa_violation,
           "The live certificate came from a CA the domain's CAA record does not allow."),
    Signal("no-hsts", _no_hsts_badge, "No or short HSTS", "send no HSTS, or a max-age under a day", False, "tls",
           lambda r: r["hsts_secs"] < 86400 and not r["preloaded"], "Without HSTS a first request can be downgraded to plain HTTP."),
    Signal("broken-ipv6", "Broken IPv6", "Broken IPv6",
           "answer on IPv4 and have an AAAA record but fail over IPv6", False, "v4aaaa",
           lambda r: not r["v6"], "A broken AAAA record is worse than none: IPv6 clients stall or fail."),
    Signal("bad-spf", lambda r: "Missing SPF" if r["detail"]["spf"].startswith("missing") else "Broken SPF",
           "Missing or broken SPF", "receive mail but publish no working SPF record", False, "mail",
           lambda r: r["checks"]["spf"] == FAIL, "SPF lists the servers allowed to send mail as the domain."),
    Signal("dmarc-weak", _dmarc_badge, "DMARC not enforced", "have no DMARC record, or p=none", False, "mail",
           lambda r: r["dmarc"] in ("", "none"), "Without an enforced DMARC policy anyone can send mail as the domain."),
    Signal("weak-dkim", "Weak DKIM key", "Weak DKIM keys", "use an RSA DKIM key under 2048 bits", False, "dkim",
           lambda r: bool(r["dkim_weak"]), "RSA keys under 2048 bits can be factored and used to forge mail."),
    Signal("geofenced", "Geofenced", "Geofenced", "answer from India but from no vantage point abroad", False, "live",
           lambda r: bool(r.get("geo_blocked")), "Citizens and officials abroad cannot reach the site.",
           True, "/meta/geofencing/"),
    Signal("badkeys", "Compromised key", "Compromised keys", "serve a key flagged by badkeys", False, "all",
           lambda r: bool(r["badkeys"]), "The key is known-weak or published, so others can impersonate the site.",
           False, "/meta/badkeys/"),
]

SIGNALS = GOOD + BAD
BY_SLUG = {s.slug: s for s in SIGNALS}


def applies(sig, r):
    return UNIVERSE[sig.universe](r)


def present(r):
    """Signals a site shows, good then bad, in list order."""
    return [s for s in SIGNALS if applies(s, r) and s.member(r)]


def href(sig):
    return sig.href or f"/check/{sig.slug}/"


def badge_parts(sig, r):
    """Badge text, or [(level, text, title)] for a tiered badge."""
    return sig.badge(r) if callable(sig.badge) else sig.badge or sig.label


def badge_text(sig, r):
    b = badge_parts(sig, r)
    return b if isinstance(b, str) else " ".join(t for _, t, _ in b)


def badge(sig, r):
    cls = "good" if sig.good else "bad"
    b = badge_parts(sig, r)
    if isinstance(b, str):
        return f'<a class="sig {cls}" href="{href(sig)}" title="{escape(sig.why)}">{escape(b)}</a>'
    segs = "".join(f'<span class="t{lv}" title="{escape(ti)}">{escape(t)}</span>' for lv, t, ti in b)
    return f'<a class="sig {cls} tiered" href="{href(sig)}">{segs}</a>'


def shown(r, max_good=4):
    """A few good signals and every bad one, for badges."""
    sigs = [s for s in present(r) if s.badge]
    return [s for s in sigs if s.good][:max_good] + [s for s in sigs if not s.good]


def badges(r):
    return "".join(badge(s, r) for s in shown(r))

"""Good and bad signals per site: one list drives badges, home cards, /check/ pages and the about page."""
from collections import namedtuple
from html import escape

from checks import FAIL, NA, human
from text import t

# slug, badge (str, r->str or r->tiers; None hides it), label, note (verb phrase), good,
# universe, member(r), why, card (home card), href (page the badge links to). Text is in text.yml.
Signal = namedtuple("Signal", "slug badge label note good universe member why card href",
                    defaults=(True, None))

UNIVERSE = {
    "all": lambda r: True,
    "live": lambda r: r["v4"] or r["v6"],
    "tls": lambda r: r["https"],
    "v4aaaa": lambda r: r["v4"] and r["aaaa"],
    "mail": lambda r: r["checks"]["spf"] != NA,
    "dkim": lambda r: r["checks"]["dkim"] != NA,
    "pqc_known": lambda r: r["https"] and r["pqc"] and r["pq_pref_known"],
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


def _b(slug):
    return t(f"signals.{slug}.badge")


# Tiered badges return [(level, text, title)]; each level is a darker green segment.
def _hsts_badge(r):
    b = _b("hsts")
    tiers = [(1, b["sent"].format(age=human(r["hsts_secs"])) if r["hsts_secs"] else "HSTS", b["sent_title"])]
    if r["hsts_preload"]:
        tiers.append((2, b["preload"], b["preload_title"]))
    if r["preloaded"]:
        tiers.append((3, b["chrome"], b["chrome_title"]))
    return tiers


def _pqc_badge(r):
    b = _b("pqc")
    tiers = [(1, b["offered"], b["offered_title"])]
    if "MLKEM" in r["pq_browser"]:
        tiers.append((2, b["default"], b["default_title"]))
    if r["pq_hrr"]:
        tiers.append((3, b["preferred"], b["preferred_title"]))
    return tiers


def _cert_badge(r):
    d = r["detail"]["cert"]
    return _b("cert-problems")["expired" if d.startswith("expired") else "mismatch" if d.startswith("hostname")
                               else "weak" if d.startswith("weak") else "untrusted"]


def _domain_badge(r):
    b = _b("domain-expiring")
    return b["soon"].format(days=r["domain_days"]) if r["domain_state"] == "soon" else b[r["domain_state"]]


def _cert_exp_badge(r):
    b = _b("cert-expiring")
    return b["soon"].format(days=r["cert_due"]) if r["cert_due"] else b["today"]


def _spf_badge(r):
    return _b("bad-spf")["missing" if r["detail"]["spf"].startswith("missing") else "broken"]


def _mx_badge(r):
    return _b("broken-mx")["all" if len(r["mx_broken"]) >= r["mx_count"] else "some"]


def _dmarc_badge(r):
    return _b("dmarc-weak")["none" if r["dmarc"] == "none" else "missing"]


def S(slug, good, universe, member, badge=None, card=True, href=None):
    """A signal; its label, note, why and static badge text come from text.yml."""
    txt = t(f"signals.{slug}")
    static = txt.get("badge") if isinstance(txt.get("badge"), str) else None
    return Signal(slug, badge or static, txt["label"], txt["note"], good, universe, member, txt["why"], card, href)


GOOD = [
    S("pqc", True, "tls", lambda r: r["pqc"], _pqc_badge),
    S("hsts", True, "tls", lambda r: r["hsts_secs"] >= 86400 or r["preloaded"], _hsts_badge),
    S("dnssec", True, "live", lambda r: r["dnssec"]),
    S("caa", True, "live", lambda r: r["caa"]),
    S("ipv6", True, "live", lambda r: r["v6"]),
    S("tls13", True, "tls", lambda r: r["tls13"]),
    S("prefers-pqc", True, "pqc_known", lambda r: r["pqc_pref"], card=False),
    S("hsts-preload", True, "tls", lambda r: r["hsts_preload"], card=False),
]

BAD = [
    S("no-https", False, "live", lambda r: not r["https"]),
    S("cert-problems", False, "tls", lambda r: r["checks"]["cert"] == FAIL, _cert_badge),
    S("domain-expiring", False, "all", lambda r: r["domain_state"] is not None, _domain_badge),
    S("cert-expiring", False, "tls", lambda r: r["cert_due"] is not None, _cert_exp_badge),
    S("legacy-tls", False, "tls", lambda r: r["checks"]["legacy"] == FAIL),
    S("broken-ciphers", False, "tls", lambda r: r["checks"]["ciphers"] == FAIL),
    S("eol-software", False, "live", lambda r: r["checks"]["eol"] == FAIL),
    S("no-pqc", False, "tls", lambda r: not r["pqc"], card=False, href="/check/pqc/#classical"),
    S("emsign", False, "tls", lambda r: bool(r["emsign"])),
    S("p256-root", False, "tls", lambda r: bool(r["p256_cas"])),
    S("caa-mismatch", False, "tls", caa_violation),
    S("broken-ipv6", False, "v4aaaa", lambda r: not r["v6"]),
    S("bad-spf", False, "mail", lambda r: r["checks"]["spf"] == FAIL, _spf_badge),
    S("dmarc-weak", False, "mail", lambda r: r["dmarc"] in ("", "none"), _dmarc_badge),
    S("broken-mx", False, "mail", lambda r: bool(r["mx_broken"]), _mx_badge),
    S("weak-dkim", False, "dkim", lambda r: bool(r["dkim_weak"]),
      lambda r: _b("weak-dkim")["broken" if r["dkim_min"] < 1024 else "weak"]),
    S("geofenced", False, "live", lambda r: bool(r.get("geo_blocked")), href="/meta/geofencing/"),
    S("badkeys", False, "all", lambda r: bool(r["badkeys"]), card=False, href="/meta/badkeys/"),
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

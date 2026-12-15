"""Where mail providers keep Indian customers' mail (sources in text.yml hosting.mail_note), and anycast CDNs."""

# MX host suffix -> documented mail location; the longest suffix wins. Others are placed by MX geolocation.
MAIL_LOCATION = {
    "mgovcloud.in": "IN", "zoho.in": "IN", "zoho.com": "US", "zoho.eu": "EU",
    "nic.in": "IN", "cdot.in": "IN", "bsnl.in": "IN", "sify.net": "IN", "rediffmailpro.com": "IN",
    "outlook.com": "IN", "google.com": "GLOBAL", "googlemail.com": "GLOBAL",
    "hostinger.com": "EU", "hostinger.in": "EU",
}

CDN_ASNS = {
    13335: "Cloudflare", 209242: "Cloudflare", 20940: "Akamai", 16625: "Akamai", 54113: "Fastly",
    30148: "Sucuri", 19551: "Imperva", 60068: "CDN77", 15169: "Google",
}


def mail_location(mx):
    mx = mx.rstrip(".").lower()
    hits = [s for s in MAIL_LOCATION if mx == s or mx.endswith("." + s)]
    return MAIL_LOCATION[max(hits, key=len)] if hits else None

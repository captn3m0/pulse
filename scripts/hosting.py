"""Where mail providers keep Indian customers' mail, and which networks are anycast CDNs. No dependencies."""

# MX host suffix -> country where the provider documents storing mail for Indian customers; longest suffix wins.
# Providers missing here are placed by geolocating their MX addresses instead.
MAIL_LOCATION = {
    "mgovcloud.in": "IN",  # Zoho for NIC: primary and DR data centres in India
    "zoho.in": "IN", "zoho.com": "US", "zoho.eu": "EU",  # Zoho serves each region from its own data centres
    "nic.in": "IN", "cdot.in": "IN", "bsnl.in": "IN", "sify.net": "IN",
    "rediffmailpro.com": "IN",
    "outlook.com": "IN",  # Microsoft 365 tenants signed up in India keep Exchange data at rest in India
    "google.com": "US", "googlemail.com": "US",  # Workspace data regions offer only the US and EU
    "hostinger.com": "EU", "hostinger.in": "EU",  # Hostinger Mail stores mailboxes in France and Germany
}

# Anycast CDNs: an address answers from the edge nearest the visitor, so it has no single country.
CDN_ASNS = {
    13335: "Cloudflare", 209242: "Cloudflare", 20940: "Akamai", 16625: "Akamai", 54113: "Fastly",
    30148: "Sucuri", 19551: "Imperva", 60068: "CDN77", 15169: "Google",
}


def mail_location(mx):
    mx = mx.rstrip(".").lower()
    hits = [s for s in MAIL_LOCATION if mx == s or mx.endswith("." + s)]
    return MAIL_LOCATION[max(hits, key=len)] if hits else None

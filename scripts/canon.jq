# Drop volatile testssl findings (timestamps, IPs, day counters, rotating ECH keys, nonces, proxy IDs) and sort the rest
def volatile: test("^(scanTime|Report-To|cookie_netscaler|cookie_bigip_f5|TLS_timestamp|ipv4_in_header|engine_problem|HTTP_headerTime|HTTP_headerAge|HTTP_clock_skew|cert_expirationStatus|intermediate_cert_expiration|clientsimulation|cookie_count|rating_doc|rating_spec|pwnedkeys)");
def stable: gsub("\\s+"; " ") | sub(" $"; "") | gsub("ech=[A-Za-z0-9+/=]+"; "ech") | gsub("Via: 1\\.1 ID-[0-9]+ "; "Via: 1.1 ")
  | gsub("'nonce-[^']+'"; "'nonce'") | gsub("[0-9a-f]{32}\\.cloudfront\\.net"; "cloudfront.net")
  | gsub("X-Cache: [A-Za-z]+ from cloudfront"; "X-Cache: from cloudfront") | gsub("x-powered-by:"; "X-Powered-By:"; "i")
  | sub("^valid for [0-9]+ seconds only \\(<daily\\)"; "valid for less than a day (<daily)");
[ .[] | select(.id | volatile | not)
  | {id, severity, finding: (.finding | stable)}
    + (if (.cve // "") != "" then {cve} else {} end) ]
| unique | sort_by(.id, .finding)

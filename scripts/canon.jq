# Drop volatile testssl findings (timestamps, IPs, day counters, rotating ECH keys, proxy IDs) and sort the rest
def volatile: test("^(scanTime|Report-To|cookie_netscaler|cookie_bigip_f5|TLS_timestamp|ipv4_in_header|engine_problem|HTTP_headerTime|HTTP_headerAge|HTTP_clock_skew|cert_expirationStatus|intermediate_cert_expiration|clientsimulation|cookie_count|rating_doc|rating_spec|pwnedkeys)");
def stable: gsub("\\s+"; " ") | sub(" $"; "") | gsub("ech=[A-Za-z0-9+/=]+"; "ech") | gsub("Via: 1\\.1 ID-[0-9]+ "; "Via: 1.1 ");
[ .[] | select(.id | volatile | not)
  | {id, severity, finding: (.finding | stable)}
    + (if (.cve // "") != "" then {cve} else {} end) ]
| unique | sort_by(.id, .finding)

#!/usr/bin/env bash
# Scan one host into results/<reversed labels>/*.json, small canonical files (no timestamps, sorted keys)
set -uo pipefail
export LC_ALL=C
host=$1
root=$(cd "$(dirname "$0")/.." && pwd)
testssl=${TESTSSL:-$root/testssl/testssl.sh}
dns=${DNS_SERVER:-1.1.1.1}
out=$root/results/$(tr '.' '\n' <<<"$host" | tac | paste -sd/)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

q() { dig +short +time=3 +tries=2 "@$dns" "$@" 2>/dev/null | grep -v "^;"; }  # timeouts print ";; ..." to stdout
ips() { q "$1" "$host" | grep -E "$2" | sort -u | jq -Rn '[inputs]'; }
txt() { q TXT "$1" | sed 's/" "//g' | tr -d '"' | grep -iE "$2" | sort -u | jq -Rn '[inputs]'; }

st() { dig +time=3 +tries=2 "@$1" A "$host" 2>/dev/null | sed -n 's/.*status: \([A-Z]*\).*/\1/p'; }
for r in "$dns" 8.8.8.8 9.9.9.9; do s=$(st "$r"); [[ $s =~ ^(NOERROR|NXDOMAIN)$ ]] && { dns=$r; break; }; done
[[ $s =~ ^(NOERROR|NXDOMAIN)$ ]] || ! jq -e '.a + .aaaa | length > 0' "$out/dns.json" >/dev/null 2>&1 \
  || { echo "$host DNS ${s:-timeout}, kept old results"; exit 3; }
a=$(ips A '^[0-9.]+$')
aaaa=$(ips AAAA ':')

probe() {
  local fam=$1 scheme=$2 code rc try
  for try in 1 2; do
    code=$(curl "-$fam" -sS -o /dev/null --max-redirs 0 -m 20 -A "pulse-scanner (+https://github.com/captn3m0/pulse)" \
      -w '%{http_code} %{redirect_url}' "$scheme://$host/" 2>/dev/null)
    rc=$?
    [ "$rc" -eq 0 ] || [ "$try" -eq 2 ] && break
    jq -e --arg f "v$fam" --arg s "$scheme" '.[$f][$s].status > 0' "$out/http.json" >/dev/null 2>&1 || break
    sleep 5
  done
  jq -n --arg c "${code%% *}" --arg r "${code#* }" --argjson rc "$rc" \
    '{status: ($c|tonumber? // 0), curl_exit: $rc, redirect: (if ($r|test("^https?://")) then ($r|sub("[?#].*$";"")) else null end)}'
}
tls_up='(.status? // 0) > 0 or ((.curl_exit? // 0) | IN(35, 51, 60))'
probes() {
  http4=null; http6=null
  [ "$a" != "[]" ] && http4=$(jq -n --argjson s "$(probe 4 https)" --argjson p "$(probe 4 http)" '{https:$s, http:$p}')
  [ "$aaaa" != "[]" ] && http6=$(jq -n --argjson s "$(probe 6 https)" --argjson p "$(probe 6 http)" '{https:$s, http:$p}')
  up=$(jq -n --argjson h "[$http4,$http6]" "[\$h[] | .https? | $tls_up] | any")
}
was_up=$(jq "[.v4, .v6 | .https? | $tls_up] | any" "$out/http.json" 2>/dev/null || echo false)
probes
[ "$up" = false ] && [ "$was_up" = true ] && { sleep 15; probes; }

group() {
  timeout 10 openssl s_client -connect "$host:443" -servername "$host" -tls1_3 -groups "$1" -brief </dev/null 2>&1 \
    | sed -n 's/^Negotiated TLS1.3 group: //p' | head -1
}
tls_failed() { jq -e 'length < 5 or any(.[]; .id == "scanProblem" and .severity == "FATAL")' "$tmp/t.json" >/dev/null 2>&1 || [ ! -s "$tmp/t.json" ]; }
pqc=null
# server_prefers_hybrid: the client ranks X25519 first and sends only its share; picking hybrid
# anyway costs the server a HelloRetryRequest, so it reflects the server's own preference.
if [ "$a$aaaa" != "[][]" ]; then
  pqc=$(jq -n --arg only "$(group X25519MLKEM768)" --arg p256 "$(group SecP256r1MLKEM768)" \
    --arg browser "$(group '*X25519MLKEM768:*X25519:secp256r1')" --arg pref "$(group '*X25519:X25519MLKEM768')" \
    '{X25519MLKEM768: ($only != ""), SecP256r1MLKEM768: ($p256 != ""),
      browser_offer: (if $browser == "" then null else $browser end),
      server_prefers_hybrid: ($pref == "X25519MLKEM768")}')
  fam=(-4); [ "$a" = "[]" ] && fam=(-6)
  tls() { rm -f "$tmp/t.json"; timeout "$1" "$testssl" --jsonfile "$tmp/t.json" --quiet --color 0 --warnings off --ip one --sneaky \
    --connect-timeout 10 --openssl-timeout 10 "${fam[@]}" -p -S -f -h -s "$host" >/dev/null 2>&1; }
  tls 900
  tls_failed && [ "$up" = true ] && { sleep 30; tls 400; }
fi
[ -s "$tmp/t.json" ] || echo '[]' >"$tmp/t.json"

dkim() {
  local sel rec p
  for sel in default dkim mail selector1 selector2 google k1 k2 s1 s2 s1024 s2048 smtp email zimbra nic mgov zoho zmail; do
    rec=$(q TXT "$sel._domainkey.$1" | tr -d '" \n')
    case $rec in *p=*) ;; *) continue ;; esac
    p=$(sed -n 's/.*p=\([^;]*\).*/\1/p' <<<"$rec")
    jq -n --arg s "$sel" --arg k "$(sed -n 's/.*k=\([^;]*\).*/\1/p' <<<"$rec")" \
      --arg bits "$(base64 -d <<<"$p" 2>/dev/null | openssl pkey -pubin -inform DER -noout -text 2>/dev/null | sed -n 's/.*(\([0-9]*\) bit).*/\1/p' | head -1)" \
      '{selector:$s, type:(if $k == "" then "rsa" else $k end), bits:($bits|tonumber? // null), revoked:($bits == "" and $k != "ed25519")}'
  done | jq -s .
}
dom=${host#www.}
# Keep in sync with PUBLIC_SUFFIXES in checks.py: the organisational domain sits one label below these.
psl=" in gov.in nic.in ac.in co.in org.in res.in edu.in net.in mil.in gen.in firm.in ind.in com org net edu info aero ac pk xn--h2brj9c appspot.com "
org() { local d=$1; while [[ $d == *.* ]]; do [[ $psl == *" ${d#*.} "* ]] && { echo "$d"; return; }; d=${d#*.}; done; echo "$1"; }
dmarc=$(txt "_dmarc.$dom" '^v=dmarc1')
odom=$(org "$dom")
# RFC 7489 6.6.3: with no record of its own, a domain falls under its organisational domain's policy.
dmarc_org=null
[[ $dmarc == "[]" && $odom != "$dom" ]] && dmarc_org=$(jq -n --arg d "$odom" --argjson r "$(txt "_dmarc.$odom" '^v=dmarc1')" \
  'if $r == [] then null else {domain:$d, record:$r} end')
email=$(jq -n --argjson mx "$(q MX "$dom" | awk '{print tolower($2)}' | sed 's/\.$//' | sort -u | jq -Rn '[inputs|select(.!="")]')" \
  --argjson spf "$(txt "$dom" '^v=spf1')" --argjson dmarc "$dmarc" --argjson dorg "$dmarc_org" \
  --argjson sts "$(txt "_mta-sts.$dom" '^v=stsv1')" --argjson rpt "$(txt "_smtp._tls.$dom" '^v=tlsrptv1')" \
  --argjson dkim "$(dkim "$dom")" '{domain:"'"$dom"'", mx:$mx, spf:$spf, dmarc:$dmarc, mta_sts:$sts, tls_rpt:$rpt, dkim:$dkim} + (if $dorg then {dmarc_org:$dorg} else {} end)')
caa=$(q CAA "$dom" | grep -Ei '^[0-9]+[[:space:]]+(issue|issuewild|iodef)[[:space:]]' | sort -u | jq -Rn '[inputs]')
dnssec=$(dig +time=3 +tries=2 +adflag "@$dns" A "$host" 2>/dev/null | grep -q 'flags:.* ad[ ;]' && echo true || echo false)

mkdir -p "$out"
keep_tls=false
tls_failed && [ -s "$out/tls-protocols.json" ] && [ "$up" = true -o "$was_up" = true ] \
  && [ "$(jq length "$out/tls-protocols.json")" -gt 0 ] && keep_tls=true
w() { jq -S . >"$out/$1.tmp" && mv "$out/$1.tmp" "$out/$1"; }
jq -n --argjson a "$a" --argjson aaaa "$aaaa" --argjson caa "$caa" --argjson dnssec "$dnssec" \
  '{a:$a, aaaa:$aaaa, caa:$caa, dnssec:$dnssec}' | w dns.json
jq -n --argjson h4 "$http4" --argjson h6 "$http6" '{v4:$h4, v6:$h6}' | w http.json
[ "$keep_tls" = true ] || jq -n --argjson pqc "$pqc" '$pqc' | w pqc.json
jq -n --argjson email "$email" '$email' | w email.json
jq -f "$root/scripts/canon.jq" "$tmp/t.json" >"$tmp/c.json"
for part in protocols kex cert http other; do
  [ "$keep_tls" = true ] && continue
  jq --arg p "$part" -f "$root/scripts/part.jq" "$tmp/c.json" \
    | jq --arg p "$part" --slurpfile old <(cat "$out/tls-$part.json" 2>/dev/null) --slurpfile was <(cat "$out"/tls-*.json 2>/dev/null) \
      --slurpfile now "$tmp/c.json" -f "$root/scripts/keep.jq" | w "tls-$part.json"
done
jq -rn --arg h "$host" --arg t "${SECONDS}s" --slurpfile d "$out/dns.json" --slurpfile w "$out/http.json" \
  --slurpfile p "$out/pqc.json" --slurpfile e "$out/email.json" --slurpfile c "$tmp/c.json" '
  def st($x): if $x == null then "-" else ($x.https.status|tostring) end;
  [$h, $t, "v4=" + st($w[0].v4), "v6=" + st($w[0].v6),
   "tls13=" + (if any($c[0][]; .id == "TLS1_3" and (.finding|startswith("offered"))) then "yes" else "no" end),
   "pqc=" + (if ($p[0].X25519MLKEM768 // false) then "yes" else "no" end),
   "emsign=" + ([$c[0][] | select(.id|test("intermediate_cert_chain|cert_caIssuers")) | .finding | select(test("emSign"))] | if length > 0 then "YES" else "no" end),
   "dmarc=" + (($e[0].dmarc[0] // "") | (capture("p=(?<p>[a-z]+)"; "i").p // "none"))] | join(" ")'

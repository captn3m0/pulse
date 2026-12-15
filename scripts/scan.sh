#!/usr/bin/env bash
# Scan never-scanned then oldest hosts (shuffled per hour to spread load per server) until the budget in minutes runs out
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
budget=${1:-90} parallel=${PARALLEL:-6}
ledger=${SCAN_LEDGER:-${XDG_STATE_HOME:-$HOME/.local/state}/pulse/scanned.tsv}
attempts=$root/.attempts
if [ "$budget" = --record ]; then
  [ -f "$attempts" ] && cat "$attempts" >>"$ledger" && echo "Recorded $(wc -l <"$attempts") hosts in $ledger"
  rm -f "$attempts"
  exit 0
fi
[[ "$budget" =~ ^[0-9]+$ && "$parallel" =~ ^[1-9][0-9]*$ ]] || { echo "bad budget or parallel" >&2; exit 2; }
mkdir -p "$(dirname "$ledger")" && touch "$ledger"
tail -n +2 "$root/domains/hosts.tsv" | cut -f1 >"$root/.hosts"
find "$root/results" -name dns.json -printf '%h\n' | while read -r d; do
  h=$(realpath --relative-to="$root/results" "$d" | tr '/' '\n' | tac | paste -sd.)
  grep -qxF "$h" "$root/.hosts" || rm -f "$d"/{dns,http,pqc,email}.json "$d"/tls-*.json
done
awk -F'\t' 'FILENAME == ARGV[1] { if ($2 > t[$1]) t[$1] = $2; next } $1 in t { print $1 "\t" t[$1] }' "$ledger" "$root/.hosts" \
  | sort >"$ledger.new" && mv "$ledger.new" "$ledger"
# SCAN_ONLY / SCAN_SKIP: host list files that split the queue between vantages
if [ -n "${SCAN_ONLY:-}" ]; then grep -Fxf "$SCAN_ONLY" "$root/.hosts" >"$root/.pool" || true
else grep -vFxf "${SCAN_SKIP:-/dev/null}" "$root/.hosts" >"$root/.pool" || true; fi
find "$root/results" -name dns.json -printf '%P\n' | sed 's#/dns.json$##' | while IFS=/ read -ra p; do
  for ((i = ${#p[@]} - 1; i >= 0; i--)); do printf '%s' "${p[i]}"; [ "$i" -gt 0 ] && printf .; done; echo
done >"$root/.have"
awk -F'\t' 'FILENAME == ARGV[1] { t[$1] = int($2 / 3600); next } FILENAME == ARGV[2] { have[$1] = 1; next }
  { print (($1 in t) ? t[$1] : ($1 in have) ? -1 : -2) "\t" $1 }' "$ledger" "$root/.have" "$root/.pool" \
  | shuf | sort -s -n -k1,1 | cut -f2 >"$root/.queue"
total=$(wc -l <"$root/.queue")
[ "$total" -gt 0 ] || { echo "no hosts to scan" >&2; exit 1; }
deadline=$(( $(date +%s) + budget * 60 ))
[ "$budget" -eq 0 ] && deadline=0
echo "Scanning stalest hosts of $total for $budget min (0 = all), $parallel in parallel, ledger $ledger"
start=$SECONDS
max_load=${MAX_LOAD:-$(( $(nproc) * 5 ))}
rm -f "$attempts"
export deadline attempts max_load
xargs -r -P "$parallel" -I{} bash -c '
  past() { [ "$deadline" -ne 0 ] && [ "$(date +%s)" -ge "$deadline" ]; }
  until past || [ "$(cut -d. -f1 /proc/loadavg)" -lt "$max_load" ]; do sleep $((RANDOM % 20 + 10)); done
  past && exit 0
  timeout 1500 "$0" "$1" || echo "$1 FAILED (exit $?)"
  printf "%s\t%s\n" "$1" "$(date +%s)" >>"$attempts"' "$root/scripts/scan-host.sh" {} <"$root/.queue" \
  | { n=0; while IFS= read -r l; do n=$((n + 1)); printf '[%d/%d] %s\n' "$n" "$total" "$l"; done; } | tee "$root/.log" || true
done_n=$(grep -c . "$root/.log" || true)
echo "Scanned $done_n of $total hosts in $(( (SECONDS - start) / 60 )) min"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  c() { grep -c -- "$1" "$root/.log" || true; }
  {
    echo "## Stalest $done_n of $total hosts"
    echo
    echo "$done_n hosts in $(( (SECONDS - start) / 60 )) min: TLS 1.3 $(c tls13=yes), PQC $(c pqc=yes),"
    echo "emSign $(c emsign=YES), IPv6 responding $(grep -c ' v6=[1-9]' "$root/.log" || true), failed $(c FAILED)."
    echo
  } >>"$GITHUB_STEP_SUMMARY"
fi
rm -f "$root/.hosts" "$root/.pool" "$root/.have" "$root/.queue" "$root/.log"

#!/usr/bin/env bash
# Scan the stalest hosts until the budget (minutes) runs out; prune results for dropped hosts
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
budget=${1:-90} parallel=${PARALLEL:-6}
ledger=${SCAN_LEDGER:-${XDG_STATE_HOME:-$HOME/.local/state}/pulse/scanned.tsv}
[[ "$budget" =~ ^[0-9]+$ && "$parallel" =~ ^[1-9][0-9]*$ ]] || { echo "bad budget or parallel" >&2; exit 2; }
mkdir -p "$(dirname "$ledger")" && touch "$ledger"
tail -n +2 "$root/domains/hosts.tsv" | cut -f1 >"$root/.hosts"
find "$root/results" -name dns.json -printf '%h\n' | while read -r d; do
  h=$(realpath --relative-to="$root/results" "$d" | tr '/' '\n' | tac | paste -sd.)
  grep -qxF "$h" "$root/.hosts" || rm -f "$d"/{dns,http,pqc,email}.json "$d"/tls-*.json
done
awk -F'\t' 'FILENAME == ARGV[1] { if ($2 > t[$1]) t[$1] = $2; next } $1 in t { print $1 "\t" t[$1] }' "$ledger" "$root/.hosts" \
  | sort >"$ledger.new" && mv "$ledger.new" "$ledger"
# Never-scanned first, then by last attempt per hour, shuffled within each hour so one NIC server is not hit 20 times at once
awk -F'\t' 'FILENAME == ARGV[1] { t[$1] = int($2 / 3600); next } { print (($1 in t) ? t[$1] : -1) "\t" $1 }' "$ledger" "$root/.hosts" \
  | shuf | sort -s -n -k1,1 | cut -f2 >"$root/.queue"
total=$(wc -l <"$root/.queue")
[ "$total" -gt 0 ] || { echo "no hosts to scan" >&2; exit 1; }
deadline=$(( $(date +%s) + budget * 60 ))
[ "$budget" -eq 0 ] && deadline=0
echo "Scanning stalest hosts of $total for $budget min (0 = all), $parallel in parallel, ledger $ledger"
start=$SECONDS
export deadline ledger
xargs -r -P "$parallel" -I{} bash -c '
  [ "$deadline" -eq 0 ] || [ "$(date +%s)" -lt "$deadline" ] || exit 0
  timeout 1500 "$0" "$1" || echo "$1 FAILED (exit $?)"
  printf "%s\t%s\n" "$1" "$(date +%s)" >>"$ledger"' "$root/scripts/scan-host.sh" {} <"$root/.queue" \
  | awk -v n="$total" '{ printf "[%d/%d] %s\n", NR, n, $0; fflush() }' | tee "$root/.log" || true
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
rm -f "$root/.hosts" "$root/.queue" "$root/.log"

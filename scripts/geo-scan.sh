#!/usr/bin/env bash
# Probe shard N of M for reachability from this vantage point into $GEO_DIR/<rev-dns>/geo.json
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
shard=${1:-0} shards=${2:-1} parallel=${PARALLEL:-20}
geodir=${GEO_DIR:-results-de}
export root geodir
tail -n +2 "$root/domains/hosts.tsv" | cut -f1 >"$root/.hosts"
mkdir -p "$root/$geodir"
find "$root/$geodir" -name geo.json -printf '%h\n' | while read -r d; do
  h=$(realpath --relative-to="$root/$geodir" "$d" | tr '/' '\n' | tac | paste -sd.)
  grep -qxF "$h" "$root/.hosts" || rm -rf "$d"
done
if [ -n "${HOSTS_FILE:-}" ]; then
  cp "$HOSTS_FILE" "$root/.shard"
else
  while read -r h; do
    [ $(( $(cksum <<<"$h" | cut -d' ' -f1) % shards )) -eq "$shard" ] && echo "$h"
  done <"$root/.hosts" >"$root/.shard"
fi
total=$(wc -l <"$root/.shard")
echo "Geo shard $shard/$shards: $total of $(wc -l <"$root/.hosts") hosts, $parallel in parallel"

geo_host() {
  local host=$1 out code fam scheme tmp
  out=$root/$geodir/$(tr '.' '\n' <<<"$host" | tac | paste -sd/)
  declare -A s
  for fam in 4 6; do
    for scheme in https http; do
      code=$(curl "-$fam" -sS -m 12 -o /dev/null --max-redirs 0 --max-filesize 1 -w '%{http_code}' \
        -A "pulse-geo (+https://github.com/captn3m0/pulse)" "$scheme://$host/" 2>/dev/null) || true
      s[$fam$scheme]=$(( 10#${code:-0} ))
    done
  done
  mkdir -p "$out"
  local a=${s[4https]} b=${s[4http]} c=${s[6https]} d=${s[6http]} reach=false
  (( a > 0 || b > 0 || c > 0 || d > 0 )) && reach=true
  tmp=$out/geo.json.tmp
  printf '{"reachable":%s,"v4":{"http":%d,"https":%d},"v6":{"http":%d,"https":%d}}\n' \
    "$reach" "$b" "$a" "$d" "$c" >"$tmp"
  mv "$tmp" "$out/geo.json"
  echo "$host v4=${s[4https]}/${s[4http]} v6=${s[6https]}/${s[6http]}"
}
export -f geo_host

start=$SECONDS
# GEO_UNTIL: epoch seconds after which no new host is started
export until=${GEO_UNTIL:-0}
xargs -r -P "$parallel" -I{} bash -c '[ "$until" -ne 0 ] && [ "$(date +%s)" -ge "$until" ] && exit 0
  timeout 120 bash -c "geo_host $0" || echo "$0 FAILED"' {} <"$root/.shard" \
  | awk -v n="$total" '{ printf "[%d/%d] %s\n", NR, n, $0; fflush() }' | tee "$root/.log" || true
echo "Geo shard $shard done: $total hosts in $(( (SECONDS - start) / 60 )) min"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "## Geo shard $shard of $shards"
    echo
    echo "$total hosts in $(( (SECONDS - start) / 60 )) min, failed $(grep -c FAILED "$root/.log" || true)."
  } >>"$GITHUB_STEP_SUMMARY"
fi
rm -f "$root/.hosts" "$root/.shard" "$root/.log"

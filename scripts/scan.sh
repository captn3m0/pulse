#!/usr/bin/env bash
# Scan shard N of M (by cksum of host), in parallel; prune results for dropped hosts
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
shard=${1:-0} shards=${2:-1} parallel=${PARALLEL:-6}
tail -n +2 "$root/domains/hosts.tsv" | cut -f1 >"$root/.hosts"
find "$root/results" -name dns.json -printf '%h\n' | while read -r d; do
  h=$(realpath --relative-to="$root/results" "$d" | tr '/' '\n' | tac | paste -sd.)
  grep -qxF "$h" "$root/.hosts" || rm -f "$d"/{dns,http,pqc,email}.json "$d"/tls-*.json
done
while read -r h; do
  [ $(( $(cksum <<<"$h" | cut -d' ' -f1) % shards )) -eq "$shard" ] && echo "$h"
done <"$root/.hosts" >"$root/.shard"
total=$(wc -l <"$root/.shard")
echo "Shard $shard/$shards: $total of $(wc -l <"$root/.hosts") hosts, $parallel in parallel"
start=$SECONDS
xargs -r -P "$parallel" -I{} bash -c 'timeout 1500 "$0" "$1" || echo "$1 FAILED (exit $?)"' "$root/scripts/scan-host.sh" {} <"$root/.shard" \
  | awk -v n="$total" '{ printf "[%d/%d] %s\n", NR, n, $0; fflush() }' || true
echo "Shard $shard done: $total hosts in $(( (SECONDS - start) / 60 )) min"
rm -f "$root/.hosts" "$root/.shard"

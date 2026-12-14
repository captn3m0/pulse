#!/usr/bin/env bash
# Scan shard N of M (by cksum of host), in parallel; prune results for dropped hosts
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
shard=${1:-0} shards=${2:-1} parallel=${PARALLEL:-6}
[ "$shard" = all ] && shard=0 shards=1
[[ "$shard" =~ ^[0-9]+$ && "$shards" =~ ^[1-9][0-9]*$ && shard -lt shards ]] || { echo "bad shard: $shard of $shards" >&2; exit 2; }
tail -n +2 "$root/domains/hosts.tsv" | cut -f1 >"$root/.hosts"
find "$root/results" -name dns.json -printf '%h\n' | while read -r d; do
  h=$(realpath --relative-to="$root/results" "$d" | tr '/' '\n' | tac | paste -sd.)
  grep -qxF "$h" "$root/.hosts" || rm -f "$d"/{dns,http,pqc,email}.json "$d"/tls-*.json
done
while read -r h; do
  [ $(( $(cksum <<<"$h" | cut -d' ' -f1) % shards )) -eq "$shard" ] && echo "$h"
done <"$root/.hosts" >"$root/.shard"
total=$(wc -l <"$root/.shard")
[ "$total" -gt 0 ] || { echo "Shard $shard/$shards matched no hosts" >&2; exit 1; }
echo "Shard $shard/$shards: $total of $(wc -l <"$root/.hosts") hosts, $parallel in parallel"
start=$SECONDS
xargs -r -P "$parallel" -I{} bash -c 'timeout 1500 "$0" "$1" || echo "$1 FAILED (exit $?)"' "$root/scripts/scan-host.sh" {} <"$root/.shard" \
  | awk -v n="$total" '{ printf "[%d/%d] %s\n", NR, n, $0; fflush() }' | tee "$root/.log" || true
echo "Shard $shard done: $total hosts in $(( (SECONDS - start) / 60 )) min"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  c() { grep -c -- "$1" "$root/.log" || true; }
  {
    echo "## Shard $shard of $shards"
    echo
    echo "$total hosts in $(( (SECONDS - start) / 60 )) min: TLS 1.3 $(c tls13=yes), PQC $(c pqc=yes),"
    echo "emSign $(c emsign=YES), IPv6 responding $(grep -c ' v6=[1-9]' "$root/.log" || true), failed $(c FAILED)."
    echo
  } >>"$GITHUB_STEP_SUMMARY"
fi
rm -f "$root/.hosts" "$root/.shard" "$root/.log"

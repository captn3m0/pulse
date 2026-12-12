#!/usr/bin/env bash
# STARTTLS scan of every distinct MX host seen in results/web, written to results/<reversed mx>/smtp.json
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
export root
rev() { tr '.' '\n' <<<"$1" | tac | paste -sd/; }
export -f rev
find "$root/results" -name email.json -exec jq -r '.mx[]' {} + | sort -u >"$root/.mx"
find "$root/results" -name smtp.json -printf '%h\n' | while read -r d; do
  h=$(realpath --relative-to="$root/results" "$d" | tr '/' '\n' | tac | paste -sd.)
  grep -qxF "$h" "$root/.mx" || rm -f "$d/smtp.json"
done
one() {
  local mx=$1 tmp
  tmp=$(mktemp -d)
  timeout 900 "$root/testssl/testssl.sh" --jsonfile "$tmp/t.json" --quiet --color 0 --warnings off --ip one \
    --connect-timeout 15 --openssl-timeout 15 -4 -t smtp -p -S -f -s "$mx:25" >/dev/null 2>&1 || true
  [ -s "$tmp/t.json" ] || echo '[]' >"$tmp/t.json"
  mkdir -p "$root/results/$(rev "$mx")"
  jq -S -f "$root/scripts/canon.jq" "$tmp/t.json" >"$root/results/$(rev "$mx")/smtp.json"
  rm -rf "$tmp"
}
export -f one
xargs -r -P "${PARALLEL:-8}" -I{} bash -c 'one "$1"' _ {} <"$root/.mx" || true
rm -f "$root/.mx"

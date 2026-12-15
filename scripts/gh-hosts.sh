#!/usr/bin/env bash
# Hosts safe to scan from GitHub runners: open from the GH vantage, IPv4-only, not behind a CDN
set -euo pipefail
cd "$(dirname "$0")/.."
host() { sed 's#^[^/]*/##; s#/[^/]*$##' | awk -F/ '{ s = $NF; for (i = NF - 1; i >= 1; i--) s = s "." $i; print s }'; }
find results-gh -name geo.json -print0 | xargs -0 -r jq -r \
  'select([.v4.http, .v4.https] | any(. >= 200 and . < 400)) | input_filename' | host | sort -u >"${TMPDIR:-/tmp}/gh.open"
find results -name dns.json -print0 | xargs -0 -r jq -r 'select(.aaaa == []) | input_filename' | host | sort -u >"${TMPDIR:-/tmp}/gh.v4only"
find results -name http.json -print0 | xargs -0 -r jq -r \
  'select([.v4.http.status?, .v4.https.status?] | any(. != null and . >= 200 and . < 400)) | input_filename' | host | sort -u >"${TMPDIR:-/tmp}/gh.india"
find results -name asn.json -print0 | xargs -0 -r jq -r 'select(any(.ips[]; .cdn)) | input_filename' | host | sort -u >"${TMPDIR:-/tmp}/gh.cdn"
comm -12 "${TMPDIR:-/tmp}/gh.open" "${TMPDIR:-/tmp}/gh.v4only" | comm -12 - "${TMPDIR:-/tmp}/gh.india" | comm -23 - "${TMPDIR:-/tmp}/gh.cdn"
rm -f "${TMPDIR:-/tmp}"/gh.{open,v4only,india,cdn}

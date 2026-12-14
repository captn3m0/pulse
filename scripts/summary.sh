#!/usr/bin/env bash
# Markdown of staged result changes per host (old -> new key facts), for $GITHUB_STEP_SUMMARY
set -uo pipefail
facts() {
  local r=$1 d=$2
  get() { git show "$r$d/$1" 2>/dev/null || echo "$2"; }
  jq -cn --argjson w "$(get http.json null)" --argjson p "$(get pqc.json null)" --argjson e "$(get email.json null)" \
    --argjson t "$(get tls-protocols.json '[]')" --argjson c "$(get tls-cert.json '[]')" '
    def st($x): if $x == null then "-" else ($x.https.status|tostring) end;
    if $w == null then {} else {
      v4: st($w.v4), v6: st($w.v6),
      tls13: any($t[]; .id == "TLS1_3" and (.finding|startswith("offered"))),
      pqc: ($p.X25519MLKEM768 // false), pqc_pref: ($p.hrr_to_hybrid // false),
      emsign: ([$c[] | .finding | select(test("emSign")) | capture("(?<r>emSign (ECC )?Root CA - [A-Z][0-9])").r] | unique | join(" ")),
      dmarc: (($e.dmarc[0] // "") | (capture("p=(?<p>[a-z]+)"; "i").p // "none"))
    } end'
}
dirs=$(git diff --cached --name-only -- results | xargs -r -n1 dirname | sort -u)
n=$(grep -c . <<<"$dirs")
echo "### $n hosts changed"
echo
echo "| Host | Change |"
echo "| --- | --- |"
while read -r d; do
  [ -n "$d" ] || continue
  host=$(sed 's#^results/##' <<<"$d" | tr '/' '\n' | tac | paste -sd.)
  old=$(facts HEAD: "$d") new=$(facts : "$d")
  change=$(jq -rn --argjson a "$old" --argjson b "$new" '
    if $a == {} then "new host"
    elif $b == {} then "removed"
    else [($a + $b | keys[]) as $k | select($a[$k] != $b[$k]) | "\($k): \($a[$k]) → \($b[$k])"] | join(", ") end')
  if [ -z "$change" ]; then
    change="details: $(git diff --cached --name-only -- "$d" | xargs -r -n1 basename | sed 's/\.json$//' | paste -sd' ')"
  fi
  echo "| \`$host\` | $change |"
done <<<"$dirs" | head -n 1000
if [ "$n" -gt 1000 ]; then echo; echo "…and $((n - 1000)) more"; fi

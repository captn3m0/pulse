# Replace findings a flaky connection broke with the last good ones from $old, for one scan only
def bad: (.finding | test("connect problem|check failed,|header reply empty|header request failed|No HTTP status code|Couldn't determine service|repeatedly zero\\.|continue with 'server defaults'"))
  or (.id == "cert_numbers" and .finding == "0");
def kept: .id == "scanProblem" and .finding == "kept from the previous scan";
($old[0] // []) as $o
| ([$now[0][].id] | unique) as $seen
| if $o == [] or any($was[][]; kept) or all($now[0][]; bad | not) or all($was[][]; .id | IN($seen[])) then . else
    [.[] | select(bad | not)] as $good | [$good[].id] as $ids
    | [$o[] | select(.id | IN($ids[]) | not)] as $kept | [$kept[].id] as $k
    | $good + $kept + [.[] | select(bad) | select(.id | IN($k[]) | not)]
    + if $p == "other" then [{id: "scanProblem", finding: "kept from the previous scan", severity: "INFO"}] else [] end
    | unique | sort_by(.id, .finding)
  end

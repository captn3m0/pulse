# Replace findings a flaky connection broke with the last good ones from $old, for one scan only
def bad: (.finding | test("connect problem|check failed,|header reply empty|header request failed|No HTTP status code|Couldn't determine service|repeatedly zero\\.|continue with 'server defaults'"))
  or (.id == "cert_numbers" and .finding == "0");
($old[0] // []) as $o
| if $o == [] or any($was[][]; bad) or all($now[0][]; bad | not) then . else
    [.[] | select(bad | not)] as $good | [$good[].id] as $ids
    | [$o[] | select(.id | IN($ids[]) | not)] as $kept | [$kept[].id] as $k
    | $good + $kept + [.[] | select(bad) | select(.id | IN($k[]) | not)] | unique | sort_by(.id, .finding)
  end

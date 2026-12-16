# Replace findings a flaky connection broke with the last good ones from $old, for one scan only
def bad: .finding | test("connect problem|check failed|header reply empty|header request failed|No HTTP status code|Couldn't determine service");
($old[0] // []) as $o
| if $o == [] or any($o[]; bad) or all(.[]; bad | not) then . else
    [.[] | select(bad | not)] as $good | [$good[].id] as $ids
    | $good + [$o[] | select(.id | IN($ids[]) | not)] + [.[] | select(bad)] | unique | sort_by(.id, .finding)
  end

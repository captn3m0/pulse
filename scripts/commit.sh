#!/usr/bin/env bash
# Commit results if anything changed, rebasing over a concurrent push
set -euo pipefail
git config user.name "github-actions[bot]"
git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
git config merge.renames false
git add results
git diff --cached --quiet && { echo "No changes"; exit 0; }
git diff --cached --shortstat
summary=$("$(dirname "$0")/summary.sh") || summary="(summary.sh failed: $?)"
echo "$summary"
[ -n "${GITHUB_STEP_SUMMARY:-}" ] && echo "$summary" >>"$GITHUB_STEP_SUMMARY"
git commit -q -m "$1" -m "$(git diff --cached --stat HEAD~0 2>/dev/null | tail -1)" -m "[skip netlify]"
remote="https://x-access-token:${GH_TOKEN}@github.com/${GITHUB_REPOSITORY}"
for _ in $(seq 1 10); do
  if ! git pull -q --rebase "$remote" master; then
    # Both sides scanned the host; ours (theirs, in a rebase) is the newer scan
    git diff --name-only --diff-filter=U -z | xargs -0 -r git checkout --theirs -- || true
    git add -A results && GIT_EDITOR=true git rebase --continue || git rebase --abort
  fi
  git push -q "$remote" HEAD:master && exit 0
  sleep $((RANDOM % 20 + 5))
done
exit 1

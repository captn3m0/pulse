#!/usr/bin/env bash
# Commit results if anything changed, rebasing over a concurrent push
set -euo pipefail
git config user.name "github-actions[bot]"
git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
git add results
git diff --cached --quiet && { echo "No changes"; exit 0; }
git diff --cached --shortstat
echo "Hosts changed: $(git diff --cached --name-only | xargs -r -n1 dirname | sort -u | wc -l)"
git commit -q -m "$1" -m "$(git diff --cached --stat HEAD~0 2>/dev/null | tail -1)"
remote="https://x-access-token:${GH_TOKEN}@github.com/${GITHUB_REPOSITORY}"
for _ in 1 2 3; do
  git pull -q --rebase "$remote" master && git push -q "$remote" HEAD:master && exit 0
  sleep 10
done
exit 1

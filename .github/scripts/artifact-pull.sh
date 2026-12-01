#!/usr/bin/env bash
# artifact-pull.sh <name-regex> <dest>: download this run's artifacts whose whole name matches the regex, one subdirectory per
# artifact (the layout of actions/download-artifact with a pattern and merge-multiple off).
# The download action lists at most the newest 1000 artifacts of a run, so in this run (thousands of artifacts) a pattern download
# silently misses the older ones. Needs GH_TOKEN, GITHUB_REPOSITORY, GITHUB_RUN_ID (a job with actions: read).
set -euo pipefail
re="$1"; dest="$2"
mkdir -p "$dest"
list="$(mktemp)"
gh api --paginate "repos/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/artifacts?per_page=100" \
  -q '.artifacts[] | select(.expired | not) | "\(.id) \(.name)"' | { grep -E "^[0-9]+ ($re)\$" || true; } > "$list"
echo "artifact-pull: $(wc -l < "$list") artifact(s) match '$re'"
export GITHUB_REPOSITORY dest
pull() {
  local id="$1" name="$2" z; z="$(mktemp)"
  for try in 1 2 3 4 5; do
    gh api "repos/$GITHUB_REPOSITORY/actions/artifacts/$id/zip" > "$z" && mkdir -p "$dest/$name" && unzip -q -o "$z" -d "$dest/$name" && rm -f "$z" && return 0
    sleep $((try * 3))
  done
  rm -f "$z"; echo "::error::artifact $name ($id) could not be downloaded" >&2; return 1
}
export -f pull
xargs -P 12 -L 1 bash -c 'pull "$0" "$1"' < "$list"
rm -f "$list"

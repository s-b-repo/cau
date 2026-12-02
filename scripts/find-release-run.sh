#!/usr/bin/env bash
# Find a push workflow for the exact release ref and commit.
set -euo pipefail

[[ $# == 3 && $1 =~ ^[a-z-]+\.yml$ && $2 =~ ^[0-9a-f]{40}$ ]] || {
    echo "usage: $0 WORKFLOW COMMIT REF" >&2
    exit 2
}

repo=${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}
server=${GITHUB_SERVER_URL:-https://github.com}
workflow=".github/workflows/$1"
commit=$2
ref=$3

# The workflow-list endpoint can omit tag runs while commit checks show them.
# Resolve each candidate through its run record before treating it as a gate.
candidates=$(gh api --paginate "repos/$repo/commits/$commit/check-runs?per_page=100" \
    --jq '.check_runs[] | select(.app.slug == "github-actions") | .details_url' |
    awk -v prefix="$server/$repo/actions/runs/" '
        index($0, prefix) == 1 {
            id = substr($0, length(prefix) + 1)
            sub(/\/.*/, "", id)
            if (id ~ /^[0-9]+$/) print id
        }' | sort -urn)

for id in $candidates; do
    if metadata=$(gh api "repos/$repo/actions/runs/$id") &&
        jq -e --arg workflow "$workflow" --arg commit "$commit" --arg ref "$ref" \
            '.path == $workflow and .head_sha == $commit and .head_branch == $ref and .event == "push"' \
            <<<"$metadata" >/dev/null; then
        printf '%s\n' "$id"
        exit 0
    fi
done

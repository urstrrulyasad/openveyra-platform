#!/usr/bin/env bash
# Wait briefly for GitHub's Actions artifact index to reflect this attempt's upload.
# Requires the workflow's read-only Actions permission; never prints the token.
set -euo pipefail
: "${PAGES_ARTIFACT:?PAGES_ARTIFACT is required}"
: "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}"
: "${GITHUB_RUN_ID:?GITHUB_RUN_ID is required}"
[[ "$PAGES_ARTIFACT" =~ ^github-pages-[0-9]+-[0-9]+$ && "$GITHUB_RUN_ID" =~ ^[0-9]+$ ]] || {
    echo "Invalid Pages artifact or workflow run identifier." >&2
    exit 1
}
for attempt in {1..12}; do
    if ids="$(timeout 15s gh api --paginate \
        "repos/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/artifacts" \
        --jq '.artifacts[] | select(.name == "'"$PAGES_ARTIFACT"'" and (.expired | not)) | .id')"; then
        if [[ "$ids" =~ ^[0-9]+$ ]]; then
            echo "Pages artifact indexed: $PAGES_ARTIFACT"
            exit 0
        elif [[ -n "$ids" ]]; then
            echo "Refusing ambiguous Pages artifact index response." >&2
            exit 1
        fi
    fi
    if [[ "$attempt" != 12 ]]; then sleep 5; fi
done
echo "Pages artifact did not become visible within the bounded retry window." >&2
exit 1

#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
temp="$(mktemp -d)"
trap 'rm -rf "$temp"' EXIT
export PATH="$temp:$PATH"
export PAGES_ARTIFACT=github-pages-123-2 GITHUB_RUN_ID=123 GITHUB_REPOSITORY=example/project
export STUB_COUNT="$temp/count"
cat > "$temp/gh" <<'STUB'
#!/usr/bin/env bash
set -eu
count=0
[[ ! -f "$STUB_COUNT" ]] || count="$(cat "$STUB_COUNT")"
count=$((count+1))
echo "$count" > "$STUB_COUNT"
[[ "$*" == *"github-pages-123-2"* ]] || exit 11
case "$STUB_CASE" in
    delayed) [[ "$count" -lt 3 ]] || echo 97 ;;
    duplicate) printf '97\n98\n' ;;
    missing) : ;;
    api_failure) exit 1 ;;
esac
STUB
printf '#!/usr/bin/env bash\nexit 0\n' > "$temp/sleep"
chmod +x "$temp/gh" "$temp/sleep"
export STUB_CASE=delayed
bash "$root/scripts/wait_pages_artifact.sh"
[[ "$(cat "$STUB_COUNT")" == 3 ]]
for STUB_CASE in duplicate missing api_failure; do
    export STUB_CASE
    rm -f "$STUB_COUNT"
    if bash "$root/scripts/wait_pages_artifact.sh"; then
        echo "Unexpected success: $STUB_CASE" >&2
        exit 1
    fi
    if [[ "$STUB_CASE" == duplicate ]]; then
        [[ "$(cat "$STUB_COUNT")" == 1 ]]
    else
        [[ "$(cat "$STUB_COUNT")" == 12 ]]
    fi
done
export PAGES_ARTIFACT='../invalid'
if bash "$root/scripts/wait_pages_artifact.sh"; then
    echo "Unsafe artifact identifier accepted" >&2
    exit 1
fi
echo "Pages artifact lookup: 5 scenarios passed."

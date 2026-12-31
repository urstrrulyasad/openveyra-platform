#!/usr/bin/env bash
# Retry only explicitly identified transient Maven repository resolution failures.
# Never skip tests or transform a failing verification into success.
set -uo pipefail
umask 077
log="$(mktemp)" || exit 1
trap 'rm -f -- "$log"' EXIT
attempt=1
while :; do
    flags=()
    if (( attempt > 1 )); then
        # Force a fresh check of a missing artifact rather than reusing a
        # cached failed resolution from the first attempt.
        flags+=(-U)
    fi
    mvn "${flags[@]}" "$@" 2>&1 | tee "$log"
    outcomes=("${PIPESTATUS[@]}")
    rc="${outcomes[0]}"
    if (( outcomes[1] != 0 )); then exit "${outcomes[1]}"; fi
    if (( rc == 0 )); then exit 0; fi
    if (( attempt >= 3 )); then exit "$rc"; fi
    # Both conditions must appear in Maven diagnostics, and failures in
    # compilation/testing are not retryable even if a transfer also failed.
    if ! grep -Eq 'PluginResolutionException|DependencyResolutionException|Plugin .* could not be resolved|Could not resolve dependencies' "$log" ||
       ! grep -Eq 'status code: (429|502|503|504)([^0-9]|$)' "$log" ||
       grep -Eq 'COMPILATION ERROR|There are test failures|Failures: [1-9][0-9]*|Errors: [1-9][0-9]*' "$log"; then
        exit "$rc"
    fi
    delay=$((attempt * 20))
    printf 'Transient Maven repository resolution failure; retry %d/2 in %ds.\n' "$attempt" "$delay" >&2
    sleep "$delay"
    attempt=$((attempt + 1))
done

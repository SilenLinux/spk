#!/usr/bin/env bash
set -euo pipefail

binary="${1:?usage: cli_smoke.sh /path/to/spk}"

"$binary" help >/dev/null
"$binary" version | grep -q '^spk 0\.1\.0$'

if "$binary" get 2>/dev/null; then
    echo "FAIL: 'get' without an argument unexpectedly succeeded" >&2
    exit 1
fi

set +e
output="$("$binary" get hello 2>&1)"
status=$?
set -e
if [[ $status -ne 3 ]]; then
    echo "FAIL: pending command returned $status instead of 3" >&2
    exit 1
fi
grep -q 'not implemented' <<<"$output"

set +e
"$binary" frobnicate >/dev/null 2>&1
status=$?
set -e
if [[ $status -ne 2 ]]; then
    echo "FAIL: unknown command returned $status instead of 2" >&2
    exit 1
fi

echo "spk CLI smoke test passed"

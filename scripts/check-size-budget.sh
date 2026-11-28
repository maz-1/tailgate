#!/bin/sh
# Fails when a stripped Tailgate binary exceeds the embedded footprint budget.
# Usage: scripts/check-size-budget.sh <binary> [max-bytes]
set -eu

binary="${1:-}"
budget="${2:-4194304}"

if [ -z "${binary}" ] || [ ! -f "${binary}" ]; then
    echo "usage: $0 <path-to-tailgate-binary> [max-bytes]" >&2
    exit 2
fi

size=$(wc -c < "${binary}" | tr -d ' ')
echo "tailgate: ${size} bytes ($((size / 1024)) KiB), budget: ${budget} bytes ($((budget / 1024)) KiB)"

if [ "${size}" -gt "${budget}" ]; then
    echo "error: tailgate exceeds the size budget by $((size - budget)) bytes" >&2
    exit 1
fi

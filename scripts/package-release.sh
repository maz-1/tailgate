#!/bin/sh
# Packages a stripped Tailgate binary with license, docs, and init templates.
# Usage: scripts/package-release.sh <version> <binary> <triple> [output-dir]
set -eu

version="${1:-}"
binary="${2:-}"
triple="${3:-}"
output="${4:-dist}"

if [ -z "${version}" ] || [ -z "${triple}" ] || [ ! -f "${binary}" ]; then
    echo "usage: $0 <version> <binary> <triple> [output-dir]" >&2
    exit 2
fi

repo_root=$(cd "$(dirname "$0")/.." && pwd)
name="tailgate-${version}-${triple}"
stage="${output}/${name}"

rm -rf "${stage}"
mkdir -p "${stage}/contrib/init"
cp "${binary}" "${stage}/tailgate"
chmod 0755 "${stage}/tailgate"
cp "${repo_root}/LICENSE.md" "${repo_root}/README.md" "${stage}/"
cp "${repo_root}"/contrib/init/* "${stage}/contrib/init/"

tar -C "${output}" -czf "${output}/${name}.tar.gz" "${name}"
printf '%s\n' "${output}/${name}.tar.gz"

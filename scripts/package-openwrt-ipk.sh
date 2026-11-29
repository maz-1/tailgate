#!/bin/sh
# Builds an OpenWrt .ipk (21.02+ tar.gz container) from an already stripped Linux binary.
#
# The package is named "tailscale" on purpose: LuCI's luci-app-tailscale depends on that package and
# invokes /usr/sbin/tailscale and /usr/sbin/tailscaled, so shipping those two entry points keeps the
# app working without patches.
#
# Usage: scripts/package-openwrt-ipk.sh <binary> <version> <arch> [output-dir]
#   arch is the opkg architecture of the target, e.g. mipsel_24kc for MT7621.
set -eu

binary="${1:-}"
version="${2:-}"
arch="${3:-}"
output="${4:-dist}"

if [ -z "${binary}" ] || [ -z "${version}" ] || [ -z "${arch}" ] || [ ! -f "${binary}" ]; then
    echo "usage: $0 <binary> <version> <arch> [output-dir]" >&2
    exit 2
fi

mkdir -p "${output}"
work=$(mktemp -d)
trap 'rm -rf "${work}"' EXIT

mkdir -p "${work}/data/usr/sbin" "${work}/control"
install -m 0755 "${binary}" "${work}/data/usr/sbin/tailgate"
ln -s tailgate "${work}/data/usr/sbin/tailscale"
ln -s tailgate "${work}/data/usr/sbin/tailscaled"

installed_size=$(du -sk "${work}/data" | cut -f1)
cat > "${work}/control/control" <<EOF
Package: tailscale
Version: ${version}
Architecture: ${arch}
Section: net
Priority: optional
Installed-Size: ${installed_size}
Maintainer: Tailgate <tailgate@example.invalid>
Provides: tailgate
Description: Tailscale-compatible WireGuard client (Tailgate, C++)
 A drop-in replacement for the tailscale/tailscaled command line used by
 luci-app-tailscale: same flags, same LocalAPI socket and a tailscale0 TUN
 device. Statically linked, so it carries no libstdc++ dependency.
EOF
chmod 0644 "${work}/control/control"

printf '2.0\n' > "${work}/debian-binary"

( cd "${work}/data" && tar --numeric-owner --owner=0 --group=0 -czf "${work}/data.tar.gz" . )
( cd "${work}/control" && tar --numeric-owner --owner=0 --group=0 -czf "${work}/control.tar.gz" . )

name="tailscale_${version}_${arch}.ipk"
( cd "${work}" && tar --numeric-owner --owner=0 --group=0 -czf "${output}/${name}" \
    ./debian-binary ./control.tar.gz ./data.tar.gz )

printf '%s\n' "${output}/${name}"

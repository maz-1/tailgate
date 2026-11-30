#!/bin/sh
# Package an existing luci-app-tailscale checkout as an OpenWrt architecture-independent ipk.
# Usage: scripts/package-luci-ipk.sh <luci-source-dir> <version> [output-dir]
set -eu

src=${1:-}
version=${2:-}
out=${3:-dist}
if [ -z "$src" ] || [ -z "$version" ] || [ ! -d "$src/htdocs" ] || [ ! -d "$src/root" ]; then
    echo "usage: $0 <luci-source-dir> <version> [output-dir]" >&2
    exit 2
fi

mkdir -p "$out"
out=$(cd "$out" && pwd -P)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/data/www" "$work/control"
cp -a "$src/htdocs/." "$work/data/www/"
cp -a "$src/root/." "$work/data/"

find "$work/data" -type d -exec chmod 755 {} +
find "$work/data" -type f -exec chmod 644 {} +
chmod 755 "$work/data/usr/sbin/tailscale_helper" \
    "$work/data/etc/init.d/tailscale" \
    "$work/data/etc/hotplug.d/iface/40-tailscale" \
    "$work/data/etc/uci-defaults/40_luci-tailscale"

installed_size=$(du -sk "$work/data" | cut -f1)
cat > "$work/control/control" <<EOF
Package: luci-app-tailscale
Version: ${version}
Depends: luci-base, tailscale
Architecture: all
Section: luci
Priority: optional
Installed-Size: ${installed_size}
Maintainer: asvow
Description: LuCI support for Tailscale
 Web UI, init script and hotplug glue for the tailscale package.
EOF
chmod 0644 "$work/control/control"
cat > "$work/control/postinst" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] || {
    ( . /etc/uci-defaults/40_luci-tailscale ) && rm -f /etc/uci-defaults/40_luci-tailscale
    rm -f /tmp/luci-indexcache
    /etc/init.d/rpcd reload 2>/dev/null
}
exit 0
EOF
chmod 0755 "$work/control/postinst"
printf '2.0\n' > "$work/debian-binary"
( cd "$work/data" && tar --numeric-owner --owner=0 --group=0 -czf "$work/data.tar.gz" . )
( cd "$work/control" && tar --numeric-owner --owner=0 --group=0 -czf "$work/control.tar.gz" . )
name="luci-app-tailscale_${version}_all.ipk"
( cd "$work" && tar --numeric-owner --owner=0 --group=0 -czf "$out/$name" \
    ./debian-binary ./control.tar.gz ./data.tar.gz )
printf '%s\n' "$out/$name"
#!/usr/bin/env bash
# Builds xray-lite for all router architectures, packs squashfs images,
# and creates installable OpenWrt .ipk packages + universal bundles in ./dist.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

DEFAULT_VER="0.2.2"
[ -f "$ROOT/VERSION" ] && DEFAULT_VER="$(tr -d ' \r\n' < "$ROOT/VERSION")"
VERSION="${VERSION:-$DEFAULT_VER}"
ARCHS="${*:-arm64 armv7 mipsle mips amd64}"
DIST="$ROOT/dist"
rm -rf "$DIST"
mkdir -p "$DIST" "$ROOT/bin" "$ROOT/bin-sqfs"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

if [ "${SKIP_SQFS:-0}" = "1" ]; then
	echo "[1/4] Using prebuilt ./bin-sqfs/lite-*.sqfs images..."
	for a in $ARCHS; do
		if [ ! -s "$ROOT/bin-sqfs/lite-$a.sqfs" ]; then
			echo "missing prebuilt squashfs core: bin-sqfs/lite-$a.sqfs" >&2
			exit 1
		fi
	done
	echo "[2/4] Skipping squashfs repack..."
else
	if [ "${SKIP_BUILD:-0}" != "1" ]; then
		echo "[1/4] Building xray-lite ($ARCHS)..."
		BUILD_FULL="${BUILD_FULL:-0}" bash "$ROOT/build.sh" $ARCHS
	else
		echo "[1/4] Using prebuilt ./bin/lite-* binaries..."
	fi

	echo "[2/4] Packing squashfs images (xz, 1M block, no BCJ filters)..."
	for a in $ARCHS; do
		mkdir -p "$WORK/sqfs-$a"
		cp "$ROOT/bin/lite-$a" "$WORK/sqfs-$a/xray"
		chmod 0755 "$WORK/sqfs-$a/xray"
		rm -f "$ROOT/bin-sqfs/lite-$a.sqfs"
		mksquashfs "$WORK/sqfs-$a" "$ROOT/bin-sqfs/lite-$a.sqfs" \
			-comp xz -b 1M -Xdict-size 100% -noappend -quiet -no-progress -all-root >/dev/null
	done
fi

# Helper: build standard OpenWrt opkg 2.0 .ipk (outer tar.gz with debian-binary, control.tar.gz, data.tar.gz)
make_ipk() {
	local pkg_dir="$1" out_ipk="$2"
	find "$pkg_dir" -type f \( -name '*.sh' -o -name '*.js' -o -name '*.json' -o -path '*/init.d/*' -o -path '*/rpcd/*' -o -path '*/uci-defaults/*' -o -path '*/CONTROL/*' \) \
		-exec sed -i 's/\r$//' {} +
	printf '2.0\n' > "$pkg_dir/debian-binary"
	( cd "$pkg_dir/CONTROL" && tar --numeric-owner --owner=0 --group=0 -czf "$pkg_dir/control.tar.gz" . )
	( cd "$pkg_dir/data"    && tar --numeric-owner --owner=0 --group=0 -czf "$pkg_dir/data.tar.gz" . )
	( cd "$pkg_dir" && tar --numeric-owner --owner=0 --group=0 -czf "$out_ipk" ./debian-binary ./control.tar.gz ./data.tar.gz )
}

echo "[3/4] Building luci-app-keqwrt_${VERSION}_all.ipk..."
UI_PKG="$WORK/luci-pkg"
mkdir -p "$UI_PKG/CONTROL" "$UI_PKG/data"
cp -r "$ROOT/openwrt/files/"* "$UI_PKG/data/"
mkdir -p "$UI_PKG/data/usr/share/keqwrt"
printf '%s\n' "$VERSION" > "$UI_PKG/data/usr/share/keqwrt/version"
chmod 0755 \
	"$UI_PKG/data/etc/init.d/keqwrt" \
	"$UI_PKG/data/etc/uci-defaults/99-keqwrt" \
	"$UI_PKG/data/usr/libexec/keqwrt/firewall.sh" \
	"$UI_PKG/data/usr/libexec/keqwrt/ipv6.sh" \
	"$UI_PKG/data/usr/libexec/keqwrt/update.sh" \
	"$UI_PKG/data/usr/libexec/rpcd/luci.keqwrt"

INSTALLED_UI=$(du -sb "$UI_PKG/data" | awk '{print $1}')
cat > "$UI_PKG/CONTROL/control" <<EOF
Package: luci-app-keqwrt
Version: ${VERSION}
Depends: libc, luci-base, rpcd, ca-bundle, kmod-loop, kmod-nft-tproxy, kmod-nft-socket
Section: luci
Architecture: all
Installed-Size: ${INSTALLED_UI}
Description: keqwrt native OpenWrt VPN client (VLESS Reality/XHTTP, Hysteria2, AmneziaWG)
EOF

cat > "$UI_PKG/CONTROL/postinst" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
[ -x /etc/uci-defaults/99-keqwrt ] && /etc/uci-defaults/99-keqwrt && rm -f /etc/uci-defaults/99-keqwrt
/etc/init.d/keqwrt enable >/dev/null 2>&1 || true
exit 0
EOF
cat > "$UI_PKG/CONTROL/prerm" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
/etc/init.d/keqwrt stop >/dev/null 2>&1 || true
/usr/libexec/keqwrt/firewall.sh stop >/dev/null 2>&1 || true
/etc/init.d/keqwrt disable >/dev/null 2>&1 || true
exit 0
EOF
chmod 0755 "$UI_PKG/CONTROL/postinst" "$UI_PKG/CONTROL/prerm"

make_ipk "$UI_PKG" "$DIST/luci-app-keqwrt_${VERSION}_all.ipk"

# Helper: locate or fetch static apk-tools v3 for building OpenWrt 25.12+ .apk packages
ensure_apk_mkpkg() {
	if command -v apk >/dev/null 2>&1 && apk --version 2>/dev/null | grep -q '^apk-tools 3\.'; then
		command -v apk
		return 0
	fi
	local cache="$ROOT/tools/apktool/apk.static"
	if [ -x "$cache" ]; then
		echo "$cache"
		return 0
	fi
	if [ "$(uname -m)" = "x86_64" ] && command -v curl >/dev/null 2>&1; then
		mkdir -p $ROOT/tools/apktool
		local pkg
		pkg=$(curl -fsSL https://dl-cdn.alpinelinux.org/alpine/edge/main/x86_64/ | grep -oE 'apk-tools-static-3[^"]+\.apk' | head -n 1)
		if [ -n "$pkg" ]; then
			curl -fsSL "https://dl-cdn.alpinelinux.org/alpine/edge/main/x86_64/$pkg" -o "$ROOT/tools/apktool/$pkg"
			( cd $ROOT/tools/apktool && (tar -xzf "$pkg" sbin/apk.static 2>/dev/null || tar -xf "$pkg" sbin/apk.static) && mv sbin/apk.static ./apk.static && chmod +x ./apk.static )
			if [ -x "$cache" ]; then
				echo "$cache"
				return 0
			fi
		fi
	fi
	echo ""
}

APK_BIN="$(ensure_apk_mkpkg)"

cat > "$WORK/apk-postinst.sh" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
chmod 0755 /etc/init.d/keqwrt /etc/uci-defaults/99-keqwrt /usr/libexec/keqwrt/firewall.sh /usr/libexec/keqwrt/ipv6.sh /usr/libexec/keqwrt/update.sh /usr/libexec/rpcd/luci.keqwrt 2>/dev/null || true

update_active() {
	[ -f /var/run/keqwrt-update/lock ] && command -v flock >/dev/null 2>&1 &&
		! flock -n 8 8</var/run/keqwrt-update/lock 2>/dev/null
}

core_running() {
	for exe in /proc/[0-9]*/exe; do
		[ "$exe" -ef /var/run/keqwrt/core/xray ] && return 0
	done
	return 1
}

core_mounted() {
	awk '$2 ~ /\/run\/keqwrt\/core$/ && $3 == "squashfs" { f = 1 } END { exit !f }' /proc/mounts 2>/dev/null
}

was_running=0
had_stopped=0
stopped_core=0
if ! update_active; then
	rm -f /tmp/keqwrt/xray.sqfs
	if core_running || core_mounted; then
		core_running && was_running=1
		[ -f /var/run/keqwrt/stopped ] && had_stopped=1
		stopped_core=1
		if command -v ubus >/dev/null 2>&1; then
			ubus call service delete '{"name":"keqwrt"}' >/dev/null 2>&1 || true
		fi
		[ -x /etc/init.d/keqwrt ] && /etc/init.d/keqwrt stop >/dev/null 2>&1 || true
		i=0
		while [ "$i" -lt 15 ] && core_running; do
			sleep 1
			i=$((i + 1))
		done
		if core_running; then
			for exe in /proc/[0-9]*/exe; do
				[ "$exe" -ef /var/run/keqwrt/core/xray ] || continue
				pid=${exe%/exe}
				kill -TERM "${pid##*/}" 2>/dev/null || true
			done
			i=0
			while [ "$i" -lt 5 ] && core_running; do
				sleep 1
				i=$((i + 1))
			done
		fi
		j=0
		while core_mounted && [ "$j" -lt 10 ]; do
			umount /var/run/keqwrt/core 2>/dev/null && continue
			if command -v ubus >/dev/null 2>&1; then
				ubus call service delete '{"name":"keqwrt"}' >/dev/null 2>&1 || true
			fi
			sleep 1
			j=$((j + 1))
		done
	fi
fi

[ -x /etc/uci-defaults/99-keqwrt ] && /etc/uci-defaults/99-keqwrt
rm -f /etc/uci-defaults/99-keqwrt
/etc/init.d/keqwrt enable >/dev/null 2>&1 || true

if [ "$was_running" = "1" ]; then
	rm -f /var/run/keqwrt/stopped
	/etc/init.d/keqwrt start >/dev/null 2>&1 || true
elif [ "$stopped_core" = "1" ] && [ "$had_stopped" = "0" ]; then
	rm -f /var/run/keqwrt/stopped
fi
exit 0
EOF

cat > "$WORK/apk-prerm.sh" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
/etc/init.d/keqwrt stop >/dev/null 2>&1 || true
/usr/libexec/keqwrt/firewall.sh stop >/dev/null 2>&1 || true
/etc/init.d/keqwrt disable >/dev/null 2>&1 || true
while umount /var/run/keqwrt/core 2>/dev/null; do :; done
rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache* 2>/dev/null || true
exit 0
EOF

cat > "$WORK/apk-postrm.sh" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
/etc/init.d/rpcd restart >/dev/null 2>&1 || true
exit 0
EOF
sed -i 's/\r$//' "$WORK/apk-postinst.sh" "$WORK/apk-prerm.sh" "$WORK/apk-postrm.sh"

echo "[4/4] Building per-arch .ipk, .apk (OpenWrt 25.12+), and universal bundles..."
for a in $ARCHS; do
	CORE_PKG="$WORK/core-$a"
	mkdir -p "$CORE_PKG/CONTROL" "$CORE_PKG/data/usr/share/keqwrt"
	cp "$ROOT/bin-sqfs/lite-$a.sqfs" "$CORE_PKG/data/usr/share/keqwrt/xray.sqfs"
	chmod 0644 "$CORE_PKG/data/usr/share/keqwrt/xray.sqfs"
	SZ=$(stat -c %s "$CORE_PKG/data/usr/share/keqwrt/xray.sqfs")

	# Architecture: all in opkg header avoids rejecting custom subtarget strings (aarch64_cortex-a53 vs generic)
	cat > "$CORE_PKG/CONTROL/control" <<EOF
Package: keqwrt-core
Version: ${VERSION}
Depends: libc, ca-bundle, kmod-loop
Section: net
Architecture: all
Installed-Size: ${SZ}
Description: xray-lite squashfs core for keqwrt (${a})
EOF
	cat > "$CORE_PKG/CONTROL/postinst" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0

update_active() {
	[ -f /var/run/keqwrt-update/lock ] && command -v flock >/dev/null 2>&1 &&
		! flock -n 8 8</var/run/keqwrt-update/lock 2>/dev/null
}

core_running() {
	for exe in /proc/[0-9]*/exe; do
		[ "$exe" -ef /var/run/keqwrt/core/xray ] && return 0
	done
	return 1
}

core_mounted() {
	awk '$2 ~ /\/run\/keqwrt\/core$/ && $3 == "squashfs" { f = 1 } END { exit !f }' /proc/mounts 2>/dev/null
}

if ! update_active; then
	rm -f /tmp/keqwrt/xray.sqfs
	if core_running || core_mounted; then
		was_running=0
		had_stopped=0
		core_running && was_running=1
		[ -f /var/run/keqwrt/stopped ] && had_stopped=1
		if command -v ubus >/dev/null 2>&1; then
			ubus call service delete '{"name":"keqwrt"}' >/dev/null 2>&1 || true
		fi
		[ -x /etc/init.d/keqwrt ] && /etc/init.d/keqwrt stop >/dev/null 2>&1 || true
		i=0
		while [ "$i" -lt 15 ] && core_running; do
			sleep 1
			i=$((i + 1))
		done
		if core_running; then
			for exe in /proc/[0-9]*/exe; do
				[ "$exe" -ef /var/run/keqwrt/core/xray ] || continue
				pid=${exe%/exe}
				kill -TERM "${pid##*/}" 2>/dev/null || true
			done
			i=0
			while [ "$i" -lt 5 ] && core_running; do
				sleep 1
				i=$((i + 1))
			done
		fi
		j=0
		while core_mounted && [ "$j" -lt 10 ]; do
			umount /var/run/keqwrt/core 2>/dev/null && continue
			if command -v ubus >/dev/null 2>&1; then
				ubus call service delete '{"name":"keqwrt"}' >/dev/null 2>&1 || true
			fi
			sleep 1
			j=$((j + 1))
		done
		[ -x /etc/init.d/rpcd ] && /etc/init.d/rpcd restart >/dev/null 2>&1 || true
		if [ "$was_running" = "1" ]; then
			rm -f /var/run/keqwrt/stopped
			[ -x /etc/init.d/keqwrt ] && /etc/init.d/keqwrt start >/dev/null 2>&1 || true
		elif [ "$had_stopped" = "0" ]; then
			rm -f /var/run/keqwrt/stopped
		fi
	fi
fi
exit 0
EOF
	chmod 0755 "$CORE_PKG/CONTROL/postinst"
	make_ipk "$CORE_PKG" "$DIST/keqwrt-core_${VERSION}_${a}.ipk"

	# Combined rootfs tree (UI + init.d + rpcd + xray.sqfs)
	BDIR="$WORK/bundle-$a"
	mkdir -p "$BDIR/usr/share/keqwrt"
	cp -r "$UI_PKG/data/"* "$BDIR/"
	cp "$ROOT/bin-sqfs/lite-$a.sqfs" "$BDIR/usr/share/keqwrt/xray.sqfs"
	chmod 0755 \
		"$BDIR/etc/init.d/keqwrt" \
		"$BDIR/etc/uci-defaults/99-keqwrt" \
		"$BDIR/usr/libexec/keqwrt/firewall.sh" \
		"$BDIR/usr/libexec/keqwrt/ipv6.sh" \
		"$BDIR/usr/libexec/keqwrt/update.sh" \
		"$BDIR/usr/libexec/rpcd/luci.keqwrt"
	chmod 0644 "$BDIR/usr/share/keqwrt/xray.sqfs"

	( cd "$BDIR" && tar --numeric-owner --owner=0 --group=0 -czf "$DIST/keqwrt-${VERSION}-${a}.tar.gz" . )

	if [ -n "$APK_BIN" ]; then
		"$APK_BIN" mkpkg \
			--info "name:luci-app-keqwrt" \
			--info "version:${VERSION}-r1" \
			--info "description:keqwrt native OpenWrt VPN client (${a})" \
			--info "arch:noarch" \
			--info "license:MIT" \
			--info "depends:libc luci-base rpcd ca-bundle kmod-loop kmod-nft-tproxy kmod-nft-socket" \
			--files "$BDIR" \
			--script "post-install:$WORK/apk-postinst.sh" \
			--script "post-upgrade:$WORK/apk-postinst.sh" \
			--script "pre-deinstall:$WORK/apk-prerm.sh" \
			--script "post-deinstall:$WORK/apk-postrm.sh" \
			--output "$DIST/keqwrt-${VERSION}-${a}.apk"
	fi
done

for script in install.sh uninstall.sh; do
	cp "$ROOT/openwrt/$script" "$DIST/$script"
	sed -i 's/\r$//' "$DIST/$script"
	if [ "$script" = install.sh ]; then
		sed -i "s|^VER=.*|VER=\"\${KEQWRT_VERSION:-$VERSION}\"|" "$DIST/$script"
	fi
	chmod 0755 "$DIST/$script"
done

(
	cd "$DIST"
	rm -f SHA256SUMS
	sha256sum * | LC_ALL=C sort -k2 > "$WORK/SHA256SUMS"
	mv "$WORK/SHA256SUMS" "$DIST/SHA256SUMS"
)

printf '\n%-38s %10s\n' "Artifact" "Size"
for f in "$DIST"/*; do
	printf '%-38s %8.2f MB\n' "$(basename "$f")" "$(awk -v s="$(stat -c %s "$f")" 'BEGIN{printf "%.2f", s/1048576}')"
done

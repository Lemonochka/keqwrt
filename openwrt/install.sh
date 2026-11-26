#!/bin/sh
# Universal keqwrt installer for OpenWrt (supports opkg 22.03-24.10 and apk 25.x+).
# Usage on router:
#   sh install.sh [path_or_base_url]
set -e

SRC="${1:-}"
SCRIPT_DIR="$(cd "$(dirname "$0")" 2>/dev/null && pwd || echo ".")"
VER="${KEQWRT_VERSION:-0.1.1}"

detect_arch() {
	M=$(uname -m)
	case "$M" in
		aarch64|arm64) echo "arm64" ;;
		armv7*|arm*)   echo "armv7" ;;
		x86_64|amd64)  echo "amd64" ;;
		mips)
			# Distinguish big-endian vs little-endian MIPS via ELF endianness byte of /bin/busybox (0x01=LE, 0x02=BE)
			END=$(dd if=/bin/busybox bs=1 skip=5 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')
			if [ "$END" = "01" ]; then echo "mipsle"; else echo "mips"; fi
			;;
		mipsel*|mipsle*) echo "mipsle" ;;
		*) echo "unsupported:$M" ;;
	esac
}

install_deps() {
	if command -v opkg >/dev/null 2>&1; then
		opkg update >/dev/null 2>&1 || true
		for p in ca-bundle kmod-loop kmod-nft-tproxy kmod-nft-socket; do
			opkg install "$p" >/dev/null 2>&1 || echo "note: optional/kernel pkg $p skipped"
		done
	elif command -v apk >/dev/null 2>&1; then
		apk update >/dev/null 2>&1 || true
		for p in ca-bundle kmod-loop kmod-nft-tproxy kmod-nft-socket; do
			apk add "$p" >/dev/null 2>&1 || echo "note: optional/kernel pkg $p skipped"
		done
	fi
}

ARCH=$(detect_arch)
case "$ARCH" in
	unsupported:*)
		echo "Unsupported CPU architecture: ${ARCH#unsupported:}" >&2
		exit 1
		;;
esac
echo "Detected architecture: $ARCH"

install_deps

TARBALL="keqwrt-${VER}-${ARCH}.tar.gz"
TMP_TAR="/tmp/${TARBALL}"

if [ -n "$SRC" ] && [ -f "${SRC}/${TARBALL}" ]; then
	[ "${SRC}/${TARBALL}" = "$TMP_TAR" ] || cp "${SRC}/${TARBALL}" "$TMP_TAR"
elif [ -n "$SRC" ] && [ -f "$SRC" ]; then
	[ "$SRC" = "$TMP_TAR" ] || cp "$SRC" "$TMP_TAR"
elif [ -f "${SCRIPT_DIR}/${TARBALL}" ]; then
	[ "${SCRIPT_DIR}/${TARBALL}" = "$TMP_TAR" ] || cp "${SCRIPT_DIR}/${TARBALL}" "$TMP_TAR"
elif [ -f "/tmp/${TARBALL}" ]; then
	:
elif [ -f "./${TARBALL}" ]; then
	cp "./${TARBALL}" "$TMP_TAR"
elif [ -n "$SRC" ]; then
	URL="${SRC%/}/${TARBALL}"
	echo "Downloading ${URL}..."
	if command -v uclient-fetch >/dev/null 2>&1; then
		uclient-fetch -O "$TMP_TAR" "$URL"
	else
		wget -O "$TMP_TAR" "$URL"
	fi
else
	echo "Archive ${TARBALL} not found in ${SCRIPT_DIR} or /tmp" >&2
	exit 1
fi

WAS_ENABLED=0
if [ -x /etc/init.d/keqwrt ] && /etc/init.d/keqwrt enabled >/dev/null 2>&1; then
	WAS_ENABLED=1
fi
/etc/init.d/keqwrt stop >/dev/null 2>&1 || true
# procd stops xray asynchronously; a busy old mount would silently survive the update.
i=0
while [ "$i" -lt 15 ] && pidof xray >/dev/null 2>&1; do
	sleep 1
	i=$((i + 1))
done
if pidof xray >/dev/null 2>&1; then
	echo "xray did not stop within 15 seconds; update aborted" >&2
	exit 1
fi
while umount /var/run/keqwrt/core 2>/dev/null; do :; done
if grep -q "/run/keqwrt/core squashfs " /proc/mounts 2>/dev/null; then
	echo "Failed to unmount the old xray image; update aborted" >&2
	exit 1
fi

# Check available flash space on /overlay (or /); use /tmp for xray.sqfs if flash < 6 MB.
FREE_KB=$(df -k /usr/share 2>/dev/null | awk 'NR==2 {print $4}')
if [ -n "$FREE_KB" ] && [ "$FREE_KB" -lt 6144 ]; then
	echo "Low flash space (${FREE_KB} KB): placing UI on flash and xray.sqfs in /tmp/keqwrt"
	mkdir -p /tmp/keqwrt_unpack /tmp/keqwrt
	tar -xzf "$TMP_TAR" -C /tmp/keqwrt_unpack
	mv /tmp/keqwrt_unpack/usr/share/keqwrt/xray.sqfs /tmp/keqwrt/xray.sqfs
	cp -a /tmp/keqwrt_unpack/. /
	rm -rf /tmp/keqwrt_unpack
else
	tar -xzf "$TMP_TAR" -C /
fi
rm -f "$TMP_TAR"

chmod 0755 /etc/init.d/keqwrt /usr/libexec/keqwrt/firewall.sh /usr/libexec/rpcd/luci.keqwrt
[ -x /etc/uci-defaults/99-keqwrt ] && /etc/uci-defaults/99-keqwrt && rm -f /etc/uci-defaults/99-keqwrt
/etc/init.d/keqwrt enable >/dev/null 2>&1 || true
/etc/init.d/rpcd restart >/dev/null 2>&1 || true
for _ in 1 2 3 4 5; do ubus list luci.keqwrt >/dev/null 2>&1 && break; sleep 1; done
if [ "$WAS_ENABLED" = "1" ]; then
	/etc/init.d/keqwrt start >/dev/null 2>&1 || true
fi
rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache* 2>/dev/null || true

LAN_IP=$(uci -q get network.lan.ipaddr || echo "192.168.1.1")
echo "keqwrt installed -> http://${LAN_IP}/cgi-bin/luci/admin/services/keqwrt"

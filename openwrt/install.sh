#!/bin/sh
# Universal keqwrt installer for OpenWrt (supports opkg 22.03-24.10 and apk 25.x+).
# Usage on router:
#   sh install.sh [path_or_base_url]
set -e

SRC="${1:-}"
SCRIPT_DIR="$(cd "$(dirname "$0")" 2>/dev/null && pwd || echo ".")"
VER="${KEQWRT_VERSION:-0.1.2}"

detect_arch() {
	M=$(uname -m)
	case "$M" in
		aarch64|arm64) echo "arm64" ;;
		armv7*|arm*)   echo "armv7" ;;
		x86_64|amd64)  echo "amd64" ;;
		mips)
			# Both MIPS variants report "mips" and stock OpenWrt lacks od.
			END=$(dd if=/bin/busybox bs=1 skip=5 count=1 2>/dev/null) || END=
			case "$END" in
				"$(printf '\001')") echo "mipsle" ;;
				"$(printf '\002')") echo "mips" ;;
				*) echo "unsupported:$M (could not read ELF byte order)" ;;
			esac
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
ARCHIVE="$TMP_TAR"

if [ -n "$SRC" ] && [ -f "${SRC}/${TARBALL}" ]; then
	ARCHIVE="${SRC}/${TARBALL}"
elif [ -n "$SRC" ] && [ -f "$SRC" ]; then
	ARCHIVE="$SRC"
elif [ -f "${SCRIPT_DIR}/${TARBALL}" ]; then
	ARCHIVE="${SCRIPT_DIR}/${TARBALL}"
elif [ -f "/tmp/${TARBALL}" ]; then
	:
elif [ -f "./${TARBALL}" ]; then
	ARCHIVE="./${TARBALL}"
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

case "${ARCHIVE##*/}" in
	"$TARBALL") ;;
	keqwrt-"$VER"-*.tar.gz)
		echo "Expected $TARBALL for this router, got ${ARCHIVE##*/}" >&2
		exit 1
		;;
esac

CORE_MEMBER=$(tar -tzf "$ARCHIVE" | awk '/^(\.\/)?usr\/share\/keqwrt\/xray\.sqfs$/ {print}')
[ -n "$CORE_MEMBER" ] || { echo "Archive has no xray.sqfs image" >&2; exit 1; }
CORE_BYTES=$(tar -xOzf "$ARCHIVE" "$CORE_MEMBER" | wc -c)
[ "$CORE_BYTES" -gt 0 ] || { echo "Archive has an empty xray.sqfs image" >&2; exit 1; }
NEED_KB=$(( (CORE_BYTES + 1023) / 1024 + 256 ))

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

# Include room for the LuCI files and overlay metadata.
FREE_KB=$(df -k /usr/share 2>/dev/null | awk 'NR==2 {print $4}')
FLASH_CORE=/usr/share/keqwrt/xray.sqfs
if [ -n "$FREE_KB" ] && [ -f "$FLASH_CORE" ]; then
	if [ -f "/overlay/upper$FLASH_CORE" ] || [ ! -f "/rom$FLASH_CORE" ]; then
		OLD_KB=$(du -k "$FLASH_CORE" | awk 'NR==1 {print $1}')
		FREE_KB=$(( FREE_KB + OLD_KB ))
	fi
fi
if [ -n "$FREE_KB" ] && [ "$FREE_KB" -lt "$NEED_KB" ]; then
	echo "Low flash space (${FREE_KB} KB, ${NEED_KB} KB needed): storing xray.sqfs in RAM until reboot"
	UNPACK_DIR=$(mktemp -d /tmp/keqwrt_unpack.XXXXXX)
	trap 'rm -rf "$UNPACK_DIR"' EXIT
	mkdir -p /tmp/keqwrt
	tar -xzf "$ARCHIVE" -C "$UNPACK_DIR"
	mv "$UNPACK_DIR/usr/share/keqwrt/xray.sqfs" /tmp/keqwrt/xray.sqfs
	cp -a "$UNPACK_DIR/." /
else
	tar -xzf "$ARCHIVE" -C /
	rm -f /tmp/keqwrt/xray.sqfs
fi
[ "$ARCHIVE" != "$TMP_TAR" ] || rm -f "$TMP_TAR"

chmod 0755 /etc/init.d/keqwrt /usr/libexec/keqwrt/firewall.sh /usr/libexec/rpcd/luci.keqwrt
[ ! -f /usr/libexec/keqwrt/ipv6.sh ] || chmod 0755 /usr/libexec/keqwrt/ipv6.sh
[ -x /etc/uci-defaults/99-keqwrt ] && /etc/uci-defaults/99-keqwrt && rm -f /etc/uci-defaults/99-keqwrt
/etc/init.d/keqwrt enable >/dev/null 2>&1 || true
/etc/init.d/rpcd restart >/dev/null 2>&1 || true
for _ in 1 2 3 4 5; do ubus list luci.keqwrt >/dev/null 2>&1 && break; sleep 1; done
if [ "$WAS_ENABLED" = "1" ]; then
	/etc/init.d/keqwrt start >/dev/null 2>&1 || true
fi
rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache* 2>/dev/null || true

LAN_IP=$(uci -q get network.lan.ipaddr) || LAN_IP=
LAN_IP=${LAN_IP%%[[:space:]]*}
LAN_IP=${LAN_IP%%/*}
echo "keqwrt installed -> http://${LAN_IP:-192.168.1.1}/cgi-bin/luci/admin/services/keqwrt"

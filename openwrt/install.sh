#!/bin/sh
# Universal keqwrt installer for OpenWrt (supports opkg 22.03-24.10 and apk 25.x+).
# Usage on router:
#   sh install.sh [path_or_base_url]
set -e

SRC="${1:-}"
SCRIPT_DIR="$(cd "$(dirname "$0")" 2>/dev/null && pwd || echo ".")"
VER="${KEQWRT_VERSION:-0.2.2}"

detect_arch() {
	M=$(uname -m)
	case "$M" in
		aarch64|arm64) echo "arm64" ;;
		armv7|armv7l|armv8l) echo "armv7" ;;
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

check_ram() {
	MEM_TOTAL_KB=$(awk '/^MemTotal:/ {print $2}' "${KEQWRT_MEMINFO:-/proc/meminfo}" 2>/dev/null || echo 0)
	case "$MEM_TOTAL_KB" in
		''|*[!0-9]*) echo "Cannot read MemTotal" >&2; return 1 ;;
	esac
	if ! [ "$MEM_TOTAL_KB" -ge 98304 ]; then
		echo "Insufficient RAM (${MEM_TOTAL_KB} kB): keqwrt requires at least 128 MB RAM" >&2
		return 1
	fi
	return 0
}
check_ram || exit 1
echo "Detected architecture: $ARCH"

mkdir -p /var/run/keqwrt /var/run/keqwrt-update
exec 9>>/var/run/keqwrt-update/lock
flock -n 9 || { echo "Cannot lock keqwrt updater; installation aborted" >&2; exit 1; }
[ ! -d /var/run/keqwrt-update/rb ] || {
	echo "Preserve /var/run/keqwrt-update/rb and repair previous update first" >&2
	exit 1
}
install_deps 9>&-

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
	if [ -S /var/run/keqwrt/ctl.sock ] && [ -x /var/run/keqwrt/core/xray ] &&
		GOMEMLIMIT=24MiB /var/run/keqwrt/core/xray ctl fetch -sock /var/run/keqwrt/ctl.sock -url "$URL" -out "$TMP_TAR" -max 33554432 -timeout 90 2>/dev/null; then
		:
	elif command -v uclient-fetch >/dev/null 2>&1; then
		rm -f "$TMP_TAR" "$TMP_TAR.part"
		uclient-fetch -O "$TMP_TAR" "$URL"
	else
		rm -f "$TMP_TAR" "$TMP_TAR.part"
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
# Do not credit old files before replacement or stop the VPN before preflight.
NEED_KB=$(( (CORE_BYTES + 1023) / 1024 + 1024 ))
check_storage() {
	FREE_KB=$(df -Pk /usr/share 2>/dev/null | awk 'END {print $4}')
	[ "${FREE_KB:-0}" -ge "$NEED_KB" ] && return 0
	if [ "${KEQWRT_VOLATILE:-0}" != 1 ] || [ -e /usr/share/keqwrt/xray.sqfs ] ||
		! [ "${FREE_KB:-0}" -ge 1024 ]; then
		echo "Need $NEED_KB KiB free flash for this image and UI" >&2
		return 1
	fi
	TMP_KB=$(df -Pk /tmp 2>/dev/null | awk 'END {print $4}')
	AVAILABLE_KB=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)
	[ "${TMP_KB:-0}" -ge "$NEED_KB" ] && [ "${AVAILABLE_KB:-0}" -ge "$((NEED_KB + 24576))" ] || {
		echo "Insufficient tmpfs or RAM for a temporary core" >&2
		return 1
	}
	echo "Temporary core in /tmp: reinstall after reboot" >&2
	UNPACK_DIR=$(mktemp -d /tmp/keqwrt_unpack.XXXXXX) || return 1
	mkdir -p /tmp/keqwrt && tar -xzf "$ARCHIVE" -C "$UNPACK_DIR"
}
UNPACK_DIR=""
trap '[ -z "$UNPACK_DIR" ] || rm -rf "$UNPACK_DIR"' EXIT
check_storage || exit 1

WAS_ENABLED=0
if [ -x /etc/init.d/keqwrt ] && /etc/init.d/keqwrt enabled >/dev/null 2>&1; then
	WAS_ENABLED=1
fi
: > /var/run/keqwrt/stopped
printf '{"state":"installing"}\n' > /var/run/keqwrt-update/status.json 2>/dev/null || true
cleanup_install() {
	[ -z "$UNPACK_DIR" ] || rm -rf "$UNPACK_DIR"
	rm -f /var/run/keqwrt-update/status.json /var/run/keqwrt/stopped
}
trap cleanup_install EXIT

# Delete procd triggers before stop_service reloads fw4 so procd's 1s trigger timer never respawns xray.
if command -v ubus >/dev/null 2>&1; then
	ubus call service delete '{"name":"keqwrt"}' 9>&- >/dev/null 2>&1 || true
fi
/etc/init.d/keqwrt stop 9>&- >/dev/null 2>&1 || true
# procd stops xray asynchronously; a busy old mount would silently survive the update.
core_running() {
	# Match this image only, as uninstall.sh does. Other packages may run xray.
	for exe in /proc/[0-9]*/exe; do
		[ "$exe" -ef /var/run/keqwrt/core/xray ] && return 0
	done
	return 1
}
i=0
while [ "$i" -lt 15 ] && core_running; do
	sleep 1
	i=$((i + 1))
done
if core_running; then
	echo "xray did not stop within 15 seconds; update aborted" >&2
	exit 1
fi
while umount /var/run/keqwrt/core 2>/dev/null; do :; done
j=0
while grep -q "/run/keqwrt/core squashfs " /proc/mounts 2>/dev/null && [ "$j" -lt 10 ]; do
	if command -v ubus >/dev/null 2>&1; then
		ubus call service delete '{"name":"keqwrt"}' 9>&- >/dev/null 2>&1 || true
	fi
	sleep 1
	while umount /var/run/keqwrt/core 2>/dev/null; do :; done
	j=$((j + 1))
done
if grep -q "/run/keqwrt/core squashfs " /proc/mounts 2>/dev/null; then
	echo "Failed to unmount the old xray image; update aborted" >&2
	exit 1
fi

if [ -n "$UNPACK_DIR" ]; then
	mv "$UNPACK_DIR/usr/share/keqwrt/xray.sqfs" /tmp/keqwrt/xray.sqfs
	cp -a "$UNPACK_DIR/." /
else
	tar -xzf "$ARCHIVE" -C /
	rm -f /tmp/keqwrt/xray.sqfs
fi
[ "$ARCHIVE" != "$TMP_TAR" ] || rm -f "$TMP_TAR"

rm -f /var/run/keqwrt-update/status.json /var/run/keqwrt/stopped

chmod 0755 /etc/init.d/keqwrt /usr/libexec/keqwrt/firewall.sh /usr/libexec/rpcd/luci.keqwrt
[ ! -f /usr/libexec/keqwrt/ipv6.sh ] || chmod 0755 /usr/libexec/keqwrt/ipv6.sh
[ ! -f /usr/libexec/keqwrt/update.sh ] || chmod 0755 /usr/libexec/keqwrt/update.sh
[ -x /etc/uci-defaults/99-keqwrt ] && /etc/uci-defaults/99-keqwrt 9>&- && rm -f /etc/uci-defaults/99-keqwrt
/etc/init.d/keqwrt enable 9>&- >/dev/null 2>&1 || true
/etc/init.d/rpcd restart 9>&- >/dev/null 2>&1 || true
for _ in 1 2 3 4 5; do ubus list luci.keqwrt >/dev/null 2>&1 && break; sleep 1; done
if [ "$WAS_ENABLED" = "1" ]; then
	/etc/init.d/keqwrt start 9>&- >/dev/null 2>&1 || { echo "keqwrt start failed" >&2; exit 1; }
fi
rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache* 2>/dev/null || true

LAN_IP=$(uci -q get network.lan.ipaddr) || LAN_IP=
LAN_IP=${LAN_IP%%[[:space:]]*}
LAN_IP=${LAN_IP%%/*}
echo "keqwrt installed -> http://${LAN_IP:-192.168.1.1}/cgi-bin/luci/admin/services/keqwrt"

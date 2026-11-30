#!/bin/sh
set -eu

RUN_DIR=/var/run/keqwrt
CORE_MOUNT=$RUN_DIR/core
CORE_BIN=$CORE_MOUNT/xray
HELPERS=/usr/libexec/keqwrt

fail() {
	printf '%s\n' "$*" >&2
	exit 1
}

core_processes() {
	local exe pid found=1
	for exe in /proc/[0-9]*/exe; do
		[ "$exe" -ef "$CORE_BIN" ] || continue
		found=0
		if [ "$#" -gt 0 ]; then
			pid=${exe%/exe}
			kill "$1" "${pid##*/}" 2>/dev/null || true
		fi
	done
	return "$found"
}

wait_for_core() {
	local n=0
	while core_processes; do
		[ "$n" -lt 5 ] || return 1
		sleep 1
		n=$((n + 1))
	done
}

mount_type() {
	awk -v path="$1" '$2 == path { type = $3 } END { print type }' /proc/mounts
}

opkg_installed() {
	opkg status "$1" | grep -q '^Status: .* installed$'
}

[ -r /etc/openwrt_release ] || fail 'Run this script on the OpenWrt router.'
[ "$(id -u)" = 0 ] || fail 'Run this script as root.'

if [ -x "$HELPERS/update.sh" ] || [ -f /var/run/keqwrt-update/lock ]; then
	mkdir -p /var/run/keqwrt-update
	exec 8>>/var/run/keqwrt-update/lock
	flock -n 8 || fail 'A keqwrt update is running. Try again after it finishes.'
fi

printf '%s\n' 'Stopping keqwrt...'
rm -f "$RUN_DIR/start.seq"
if ! ubus -t 5 call service delete '{"name":"keqwrt"}' 2>/dev/null; then
	service=$(ubus -t 5 call service list '{"name":"keqwrt"}') || fail 'Cannot contact the OpenWrt service manager.'
	if printf '%s\n' "$service" | grep -q '"keqwrt"[[:space:]]*:'; then
		fail 'Could not stop the keqwrt service.'
	fi
fi
rm -f /etc/rc.d/S95keqwrt /etc/rc.d/K10keqwrt
if [ -x "$HELPERS/firewall.sh" ]; then
	"$HELPERS/firewall.sh" stop
fi

# Match the mounted executable so other Xray installations keep running.
core_processes -TERM || true
if ! wait_for_core; then
	core_processes -KILL || true
	wait_for_core || fail 'The keqwrt core is still running. Reboot the router and run this script again.'
fi

if [ -d "$CORE_MOUNT" ]; then
	mount_path=$(readlink -f "$CORE_MOUNT")
	fs_type=$(mount_type "$mount_path")
	case "$fs_type" in
		'') ;;
		squashfs)
			umount "$CORE_MOUNT" && fs_type=$(mount_type "$mount_path") && [ -z "$fs_type" ] ||
				fail 'Could not unmount the keqwrt core. Reboot the router and run this script again.'
			;;
		*) fail 'An unexpected filesystem is mounted at the keqwrt core path.' ;;
	esac
fi

ipv6_changed=
if [ -f /etc/keqwrt/ipv6_disabled ]; then
	ipv6_changed=$("$HELPERS/ipv6.sh" restore) || fail 'Could not restore the previous IPv6 settings.'
fi

if command -v apk >/dev/null && apk info -e luci-app-keqwrt >/dev/null 2>&1; then
	apk --no-network del luci-app-keqwrt || fail 'Could not remove the keqwrt APK package.'
elif command -v opkg >/dev/null; then
	set --
	for pkg in luci-app-keqwrt keqwrt-core; do
		if opkg_installed "$pkg"; then
			set -- "$@" "$pkg"
		fi
	done
	if [ "$#" -gt 0 ]; then
		opkg remove "$@" || fail 'Could not remove the keqwrt IPK packages.'
	fi
fi

printf '%s\n' 'Removing keqwrt files...'
rm -f /etc/init.d/keqwrt /etc/uci-defaults/99-keqwrt \
	/etc/hotplug.d/iface/99-keqwrt-ipv6.sh \
	"$HELPERS/firewall.sh" "$HELPERS/ipv6.sh" "$HELPERS/update.sh" \
	/usr/libexec/rpcd/luci.keqwrt \
	/usr/share/rpcd/acl.d/luci-app-keqwrt.json \
	/usr/share/luci/menu.d/luci-app-keqwrt.json \
	/usr/share/keqwrt/xray.sqfs /usr/share/keqwrt/version /tmp/keqwrt/xray.sqfs \
	/www/luci-static/resources/keqwrt/i18n.js \
	/www/luci-static/resources/view/keqwrt.js
rm -rf "$RUN_DIR" /var/run/keqwrt-update /tmp/luci-indexcache* /tmp/luci-modulecache*
rmdir "$HELPERS" /usr/share/keqwrt /tmp/keqwrt /www/luci-static/resources/keqwrt 2>/dev/null || true

if [ -x /etc/init.d/rpcd ]; then
	/etc/init.d/rpcd restart >/dev/null 2>&1 || printf '%s\n' 'Could not refresh LuCI. Reboot to refresh the menu.' >&2
fi

printf '%s\n' 'keqwrt removed. Settings and subscriptions remain in /etc/keqwrt.'
if [ "$ipv6_changed" = changed ]; then
	ubus -t 5 call network restart >/dev/null || printf '%s\n' 'IPv6 settings restored. Reboot to renew network addresses.' >&2
fi

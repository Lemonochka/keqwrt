#!/bin/sh

REPO=https://github.com/Lemonochka/keqwrt
API=https://api.github.com/repos/Lemonochka/keqwrt/releases/latest
SHARE=/usr/share/keqwrt
WORK=/var/run/keqwrt-update
STATE=$WORK/status.json
CORE_MOUNT=${CORE_MOUNT:-/var/run/keqwrt/core}
CTL_SOCK=${CTL_SOCK:-/var/run/keqwrt/ctl.sock}
INIT=/etc/init.d/keqwrt
umask 077

version() {
	case "$1" in ''|*[!0-9.]*) return 1 ;; esac
	printf '%s\n' "$1" | grep -Eq '^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$'
}

installed() {
	CURRENT=
	read -r CURRENT < "$SHARE/version" || return 1
	version "$CURRENT"
}

newer() {
	awk -v latest="$1" -v current="$2" 'BEGIN {
		split(latest, a, "."); split(current, b, ".");
		for (i = 1; i <= 3; i++)
			if (a[i]+0 != b[i]+0) exit !(a[i]+0 > b[i]+0);
		exit 1;
	}'
}

architecture() {
	case "$(uname -m)" in
		aarch64|arm64) echo arm64 ;;
		armv7|armv7l|armv8l) echo armv7 ;;
		x86_64|amd64) echo amd64 ;;
		mipsel*|mipsle*) echo mipsle ;;
		mips)
			case "$(dd if=/bin/busybox bs=1 skip=5 count=1 2>/dev/null)" in
				"$(printf '\001')") echo mipsle ;;
				"$(printf '\002')") echo mips ;;
				*) return 1 ;;
			esac ;;
		*) return 1 ;;
	esac
}

opkg_installed() {
	opkg status "$1" 2>/dev/null | grep -q '^Status: .* installed$'
}

release_files() {
	ARCH=$(architecture) || fail unsupported_arch
	KIND=archive
	if command -v apk >/dev/null && apk info -e luci-app-keqwrt >/dev/null 2>&1; then
		KIND=apk
		FILES="keqwrt-$TARGET-$ARCH.apk"
	elif command -v opkg >/dev/null && { opkg_installed luci-app-keqwrt || opkg_installed keqwrt-core; }; then
		KIND=opkg
		FILES="keqwrt-core_${TARGET}_$ARCH.ipk luci-app-keqwrt_${TARGET}_all.ipk"
	else
		FILES="keqwrt-$TARGET-$ARCH.tar.gz"
	fi
}

write_status() {
	printf '{"state":"%s","current":"%s","latest":"%s","error":"%s","checkedAt":%s}\n' \
		"$1" "$CURRENT" "${TARGET:-}" "${2:-}" "$(date +%s)" > "$STATE.new" &&
		mv -f "$STATE.new" "$STATE"
}

fail() {
	write_status error "$1"
	exit 1
}

read_status() {
	[ -r "$STATE" ] && cat "$STATE" || printf '{"state":"idle","current":"%s"}\n' "$CURRENT"
}

fetch() (
	if [ -S "$CTL_SOCK" ] && [ -x "$CORE_MOUNT/xray" ] &&
		GOMEMLIMIT=24MiB "$CORE_MOUNT/xray" ctl fetch -sock "$CTL_SOCK" -url "$1" -out "$2" -max "$3" -timeout "$4" 2>/dev/null; then
		exit 0
	fi
	rm -f "$2" "$2.part"
	ulimit -f "$(( ($3 + 511) / 512 ))" || exit 1
	if command -v uclient-fetch >/dev/null; then
		uclient-fetch -q -T "$4" -U keqwrt-updater -O "$2" "$1"
	else
		wget -q -T "$4" -U keqwrt-updater -O "$2" "$1"
	fi
)

asset_field() {
	jsonfilter -q -i "$DATA/release.json" -e "@.assets[@.name=\"$1\"].$2"
}

read_release() {
	fetch "$API" "$DATA/release.json" 131072 15 || fail github
	TAG=$(jsonfilter -q -i "$DATA/release.json" -e '@.tag_name')
	TARGET=${TAG#v}
	if [ "$TAG" = "$TARGET" ] || ! version "$TARGET"; then
		TARGET=
		fail github
	fi
	[ "$(jsonfilter -q -i "$DATA/release.json" -e '@.draft')" = false ] &&
		[ "$(jsonfilter -q -i "$DATA/release.json" -e '@.prerelease')" = false ] || fail github
}

check_files() {
	TOTAL=0
	for file in $FILES SHA256SUMS; do
		[ "$(asset_field "$file" state)" = uploaded ] || fail missing_files
		size=$(asset_field "$file" size)
		case "$size" in ''|*[!0-9]*|0*) fail missing_files ;; esac
		[ "${#size}" -le 8 ] || fail missing_files
		TOTAL=$((TOTAL + size))
	done
	[ "$(asset_field SHA256SUMS size)" -le 65536 ] || fail missing_files
}

download_update() {
	awk '/^MemTotal:/ && $2 ~ /^[0-9]+$/ && $2+0 >= 98304 {ok=1} END {exit !ok}' /proc/meminfo || fail low_memory
	tmp_free=$(df -Pk "$DATA" | awk 'END {print $4}')
	mem_free=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)
	need=$(( (TOTAL + 1023) / 1024 + 4096 ))
	[ "${tmp_free:-0}" -ge "$need" ] && [ "${mem_free:-0}" -ge "$need" ] || fail low_memory

	base="$REPO/releases/download/v$TARGET"
	fetch "$base/SHA256SUMS" "$DATA/SHA256SUMS" 65536 15 || fail download
	for file in $FILES; do
		size=$(asset_field "$file" size)
		hash=$(awk -v name="$file" '$2 == name {print $1}' "$DATA/SHA256SUMS")
		printf '%s\n' "$hash" | grep -Eq '^[0-9a-f]{64}$' || fail checksum
		fetch "$base/$file" "$DATA/$file" "$size" 60 || fail download
		[ "$(wc -c < "$DATA/$file")" -eq "$size" ] &&
			(cd "$DATA" && printf '%s  %s\n' "$hash" "$file" | sha256sum -c - >/dev/null) || fail checksum
	done
}

prepare_archive() {
	stage=$SHARE/.update
	rm -rf "$stage" && mkdir "$stage" || fail low_flash
	tar -xzf "$DATA/$FILES" -C "$stage" || fail low_flash
	[ -s "$stage$SHARE/xray.sqfs" ] &&
		[ "$(cat "$stage$SHARE/version")" = "$TARGET" ] &&
		[ -x "$stage$INIT" ] || fail missing_files
}

core_busy() {
	for exe in /proc/[0-9]*/exe; do
		[ "$exe" -ef "$CORE_MOUNT/xray" ] && return 0
	done
	return 1
}

stop_now() {
	mkdir -p /var/run/keqwrt && : > /var/run/keqwrt/stopped
	ubus call service delete '{"name":"keqwrt"}' 9>&- >/dev/null 2>&1 || true
	"$INIT" stop 9>&- >/dev/null 2>&1 || true
	mp=$(readlink -f "$CORE_MOUNT" 2>/dev/null || printf '%s' "$CORE_MOUNT")
	i=0
	while { [ -n "$1" ] && kill -0 "$1" 2>/dev/null; } || core_busy ||
		awk -v p="$mp" '$2 == p { f=1 } END { exit !f }' /proc/mounts; do
		core_busy || { umount "$CORE_MOUNT" 2>/dev/null && continue; }
		[ "$i" -lt 15 ] || return 1
		ubus call service delete '{"name":"keqwrt"}' 9>&- >/dev/null 2>&1 || true
		sleep 1; i=$((i + 1))
	done
}

stop_tunnel() {
	enabled=0; "$INIT" enabled >/dev/null 2>&1 && enabled=1
	pid=$(ubus call service list '{"name":"keqwrt"}' | jsonfilter -q -e '@.keqwrt.instances.*.pid')
	restart=1
	stop_now "$pid" || fail stop_tunnel
}

restore_tunnel() {
	restart=; rm -f /var/run/keqwrt/stopped
	if [ "$enabled" = 1 ]; then "$INIT" enable 9>&- >/dev/null 2>&1 || return 1
	else "$INIT" disable 9>&- >/dev/null 2>&1 || return 1; fi
	[ "$enabled" = 1 ] || [ -n "$pid" ] || return 0
	"$INIT" start 9>&- >/dev/null 2>&1
}

wait_for_tunnel() {
	[ -n "$pid" ] || [ "$enabled" = 1 ] || return 0
	# Boot enablement is not VPN state. An intentionally idle service has no socket.
	if [ -z "$pid" ] && vars=$("$CORE_MOUNT/xray" ctl firewall-vars -state /etc/keqwrt/state.json 2>/dev/null) &&
		[ "$(printf '%s\n' "$vars" | sed -n 's/^VPN_ON=//p')" = 0 ]; then
		return 0
	fi
	i=0
	while [ ! -S "$CTL_SOCK" ] || ! core_busy; do
		[ "$i" -lt 20 ] || return 1
		sleep 1; i=$((i + 1))
	done
	sleep 1
	[ -S "$CTL_SOCK" ] && core_busy
}

backup_install() {
	rb=$WORK/rb
	mkdir "$rb" || return 1
	discard_rb=1
	OLD_VERSION=$CURRENT
	volatile_only=
	if [ ! -s "$SHARE/xray.sqfs" ]; then
		[ -s /tmp/keqwrt/xray.sqfs ] || fail missing_files
		volatile_only=1
	fi
	# Back up keqwrt-owned files, never all LuCI apps. tmpfs wins in find_sqfs().
	set -- "$SHARE/xray.sqfs" "$SHARE/version" "$INIT" /tmp/keqwrt/xray.sqfs \
		/usr/libexec/keqwrt /usr/libexec/rpcd/luci.keqwrt \
		/www/luci-static/resources/keqwrt /www/luci-static/resources/view/keqwrt.js \
		/usr/share/luci/menu.d/luci-app-keqwrt.json /usr/share/rpcd/acl.d/luci-app-keqwrt.json \
		/etc/hotplug.d/iface/99-keqwrt-ipv6.sh /etc/uci-defaults/99-keqwrt
	need=4096
	for p do
		[ -e "$p" ] || continue
		usage=$(du -sk "$p") || return 1
		need=$((need + ${usage%%[!0-9]*}))
	done
	free=$(df -Pk "$rb" | awk 'END {print $4}')
	avail=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)
	[ "${free:-0}" -ge "$need" ] && [ "${avail:-0}" -ge "$need" ] || return 1
	for p do
		[ -e "$p" ] || continue
		rel=${p#./}; rel=${rel#/}
		mkdir -p "$rb/${rel%/*}" && cp -a "$p" "$rb/$rel" || return 1
	done
}

rollback_install() {
	rb=$WORK/rb; [ -d "$rb" ] || return 1
	stop_now "$(ubus call service list '{"name":"keqwrt"}' 2>/dev/null | jsonfilter -q -e '@.keqwrt.instances.*.pid')" || return 1
	rm -f "$CTL_SOCK" || return 1
	cp -af "$rb/." "${ROOT_PREFIX:-/}" || return 1
	# A restored temporary core must not hide a failed persistent image until reboot.
	if [ "$volatile_only" = 1 ]; then
		rm -f "$SHARE/xray.sqfs" || return 1
	fi
	installed && [ "$CURRENT" = "$OLD_VERSION" ] || return 1
	restore_tunnel && wait_for_tunnel
}

rollback_or_fail() {
	trap '' INT TERM
	restart=
	cutover=
	rollback_install || fail rollback_failed
	# A file snapshot cannot roll back apk/opkg's transaction database.
	[ "$KIND" = archive ] || fail package_repair_required
	discard_rb=1
	fail "$1"
}

apply_update() {
	if [ "$KIND" = archive ]; then
		prepare_archive
		rm -f "$DATA/$FILES"
	fi
	write_status installing || exit 1
	backup_install || fail low_memory
	stop_tunnel
	discard_rb=
	cutover=1
	ok=1
	case "$KIND" in
		apk) (cd "$DATA" && apk add --no-network --allow-untrusted "./$FILES") 9>&- || ok=0 ;;
		opkg) set --; for f in $FILES; do set -- "$@" "$DATA/$f"; done; opkg install "$@" 9>&- || ok=0 ;;
		archive)
			{ mv -f "$stage$SHARE/xray.sqfs" "$stage/core" && mv -f "$stage$SHARE/version" "$stage/version" &&
				cp -a "$stage/etc" "$stage/usr" "$stage/www" "${ROOT_PREFIX:-/}" &&
				mv -f "$stage/core" "$SHARE/xray.sqfs" && mv -f "$stage/version" "$SHARE/version"; } || ok=0
			if [ "$ok" = 1 ] && [ -x /etc/uci-defaults/99-keqwrt ]; then
				{ /etc/uci-defaults/99-keqwrt 9>&- && rm -f /etc/uci-defaults/99-keqwrt; } || ok=0
			fi ;;
	esac
	if [ "$ok" != 1 ] || ! installed || [ "$CURRENT" != "$TARGET" ]; then
		rollback_or_fail install
	fi
	rm -f /tmp/keqwrt/xray.sqfs || rollback_or_fail install
	rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache* 2>/dev/null
	if ! restore_tunnel || ! wait_for_tunnel; then
		rollback_or_fail start_tunnel
	fi
	cutover=
	discard_rb=1
}

cleanup() {
	[ -z "$restart" ] || restore_tunnel
	[ -z "$stage" ] || rm -rf "$stage"
	[ -z "$DATA" ] || rm -rf "$DATA"
	[ -z "$discard_rb" ] || rm -rf "$WORK/rb"
}

run_job() {
	stage=
	restart=
	cutover=
	discard_rb=
	trap cleanup EXIT
	trap 'if [ -n "$cutover" ]; then rollback_or_fail interrupted; else fail interrupted; fi' INT TERM
	rm -rf "$WORK/data"
	DATA=$WORK/data
	mkdir "$DATA" || fail low_memory
	read_release
	if ! newer "$TARGET" "$CURRENT"; then
		[ "$1" = check ] || fail release_changed
		write_status current
		return
	fi
	if [ "$1" = install ] && [ "$TARGET" != "$2" ]; then
		fail release_changed
	fi
	release_files
	check_files
	if [ "$1" = check ]; then
		write_status available
	else
		download_update
		apply_update
		write_status done
	fi
}

missing_version() {
	echo '{"state":"error","error":"installed_version"}'
	exit 0
}

mkdir -p "$WORK" && exec 9>>"$WORK/lock" || {
	echo '{"state":"error","error":"low_memory"}'
	exit 0
}
case "$1" in
	status)
		if flock -n 9; then
			installed || missing_version
			case "$(jsonfilter -q -i "$STATE" -e '@.state' 2>/dev/null)" in
				checking|downloading|installing) write_status error interrupted ;;
				available|current|done|error)
					# A manual upgrade may have replaced the version since the last check.
					if [ "$(jsonfilter -q -i "$STATE" -e '@.current')" != "$CURRENT" ]; then
						write_status idle
					fi ;;
			esac
		fi
		read_status ;;
	check|install)
		if ! flock -n 9; then
			read_status
			exit 0
		fi
		if [ -d "$WORK/rb" ]; then
			echo '{"state":"error","error":"repair_required"}'
			exit 0
		fi
		installed || missing_version
		if [ "$1" = install ]; then
			if ! version "$2" || ! newer "$2" "$CURRENT"; then
				printf '{"state":"error","current":"%s","error":"release_changed"}\n' "$CURRENT"
				exit 0
			fi
			TARGET=$2
			phase=downloading
		else
			phase=checking
		fi
		if ! write_status "$phase"; then
			printf '{"state":"error","current":"%s","error":"low_memory"}\n' "$CURRENT"
			exit 0
		fi
		(
			trap '' HUP
			run_job "$@"
			exit $?
		) </dev/null >/dev/null 2>&1 &
		read_status ;;
esac

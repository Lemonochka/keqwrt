#!/bin/sh

REPO=https://github.com/Lemonochka/keqwrt
API=https://api.github.com/repos/Lemonochka/keqwrt/releases/latest
SHARE=/usr/share/keqwrt
WORK=/var/run/keqwrt-update
STATE=$WORK/status.json
CORE_MOUNT=/var/run/keqwrt/core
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
		armv7*|armv8l) echo armv7 ;;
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
	tmp_free=$(df -k "$DATA" | awk 'NR == 2 {print $4}')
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

stop_tunnel() {
	enabled=0
	"$INIT" enabled >/dev/null 2>&1 && enabled=1
	pid=$(ubus call service list '{"name":"keqwrt"}' | jsonfilter -q -e '@.keqwrt.instances.*.pid')
	restart=1
	"$INIT" stop 9>&- >/dev/null 2>&1 || true
	i=0
	while [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; do
		[ "$i" -lt 15 ] || fail stop_tunnel
		sleep 1
		i=$((i + 1))
	done
	mount_path=$(readlink -f "$CORE_MOUNT")
	while awk -v p="$mount_path" '$2 == p { found=1 } END { exit !found }' /proc/mounts; do
		umount "$CORE_MOUNT" || fail stop_tunnel
	done
}

restore_tunnel() {
	restart=
	if [ "$enabled" = 1 ]; then
		"$INIT" enable 9>&- >/dev/null 2>&1 || return 1
	else
		"$INIT" disable 9>&- >/dev/null 2>&1 || return 1
	fi
	if [ "$enabled" = 1 ] || [ -n "$pid" ]; then
		"$INIT" start 9>&- >/dev/null 2>&1
	fi
}

wait_for_tunnel() {
	[ -n "$pid" ] || return 0
	i=0
	while [ ! -S /var/run/keqwrt/ctl.sock ]; do
		[ "$i" -lt 20 ] || fail start_tunnel
		sleep 1
		i=$((i + 1))
	done
}

apply_update() {
	if [ "$KIND" = archive ]; then
		# Stage on flash before stopping the VPN so ENOSPC leaves the live install intact.
		prepare_archive
	fi
	write_status installing || exit 1
	stop_tunnel
	case "$KIND" in
		apk) (cd "$DATA" && apk add --no-network --allow-untrusted "./$FILES") 9>&- || fail install ;;
		opkg)
			set --
			for file in $FILES; do set -- "$@" "$DATA/$file"; done
			opkg install "$@" 9>&- || fail install ;;
		archive)
			mv -f "$stage$SHARE/xray.sqfs" "$stage/core" || fail install
			mv -f "$stage$SHARE/version" "$stage/version" || fail install
			cp -a "$stage/etc" "$stage/usr" "$stage/www" / || fail install
			mv -f "$stage/core" "$SHARE/xray.sqfs" && mv -f "$stage/version" "$SHARE/version" || fail install
			defaults=/etc/uci-defaults/99-keqwrt
			[ ! -x "$defaults" ] || { "$defaults" 9>&- && rm -f "$defaults"; } || fail install ;;
	esac
	installed && [ "$CURRENT" = "$TARGET" ] || { CURRENT=; fail install; }
	rm -f /tmp/keqwrt/xray.sqfs
	rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache* 2>/dev/null
	restore_tunnel || fail start_tunnel
	wait_for_tunnel
}

cleanup() {
	[ -z "$restart" ] || restore_tunnel
	[ -z "$stage" ] || rm -rf "$stage"
	[ -z "$DATA" ] || rm -rf "$DATA"
}

run_job() {
	stage=
	restart=
	trap cleanup EXIT
	trap 'fail interrupted' INT TERM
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
			esac
		fi
		read_status ;;
	check|install)
		if ! flock -n 9; then
			read_status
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

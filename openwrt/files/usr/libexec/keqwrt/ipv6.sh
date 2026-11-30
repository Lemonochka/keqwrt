#!/bin/sh

CONF=/proc/sys/net/ipv6/conf
SAVED=/etc/keqwrt/ipv6_disabled
LOCK=/var/lock/keqwrt-ipv6.lock

write_value() {
	local file="$1" value="$2" current
	[ -e "$file" ] || return 0
	if current=$(cat "$file" 2>/dev/null) && [ "$current" = "$value" ]; then
		return 0
	fi
	printf '%s\n' "$value" > "$file" || [ ! -e "$file" ]
}

snapshot() {
	local file dev value
	value=$(cat "$CONF/default/disable_ipv6") || return 1
	case "$value" in 0|1) ;; *) return 1 ;; esac
	printf 'default %s\n' "$value" || return 1
	for file in "$CONF"/*/disable_ipv6; do
		case "$file" in "$CONF"/all/*|"$CONF"/default/*) continue ;; esac
		[ -f "$file" ] || continue
		dev=${file%/*}
		dev=${dev##*/}
		value=$(cat "$file" 2>/dev/null) || { [ ! -e "$file" ] && continue; return 1; }
		case "$value" in 0|1) ;; *) return 1 ;; esac
		printf '%s %s\n' "$dev" "$value" || return 1
	done
}

disable_knobs() {
	local file
	write_value "$CONF/default/disable_ipv6" 1 || return 1
	for file in "$CONF"/*/disable_ipv6; do
		case "$file" in "$CONF"/all/*|"$CONF"/default/*) continue ;; esac
		write_value "$file" 1 || return 1
	done
}

restore_knobs() {
	local file dev original name value fallback
	read -r name fallback < "$SAVED" || return 1
	[ "$name" = default ] || return 1
	case "$fallback" in 0|1) ;; *) return 1 ;; esac
	write_value "$CONF/default/disable_ipv6" "$fallback" || return 1
	for file in "$CONF"/*/disable_ipv6; do
		case "$file" in "$CONF"/all/*|"$CONF"/default/*) continue ;; esac
		dev=${file%/*}
		dev=${dev##*/}
		original=$fallback
		while read -r name value; do
			[ "$name" = "$dev" ] || continue
			case "$value" in 0|1) original=$value ;; *) return 1 ;; esac
			break
		done < "$SAVED"
		write_value "$file" "$original" || return 1
	done
}

case "$1" in
	reapply|restore) [ -f "$SAVED" ] || exit 0 ;;
	disable) ;;
	*) exit 1 ;;
esac
[ -f "$CONF/default/disable_ipv6" ] || exit 1
mkdir -p "${LOCK%/*}" || exit 1
exec 9>"$LOCK"
flock 9 || exit 1

case "$1" in
	reapply) [ ! -f "$SAVED" ] || disable_knobs ;;
	disable)
		if [ -f "$SAVED" ]; then
			disable_knobs
			exit $?
		fi
		mkdir -p "${SAVED%/*}" || exit 1
		tmp=$(mktemp "$SAVED.XXXXXX") || exit 1
		if ! snapshot > "$tmp" || ! mv -f "$tmp" "$SAVED"; then
			rm -f "$tmp"
			exit 1
		fi
		if ! disable_knobs; then
			restore_knobs && rm -f "$SAVED"
			exit 1
		fi
		echo changed
		;;
	restore)
		[ -f "$SAVED" ] || exit 0
		if ! restore_knobs || ! rm -f "$SAVED"; then
			disable_knobs
			exit 1
		fi
		echo changed
		;;
esac

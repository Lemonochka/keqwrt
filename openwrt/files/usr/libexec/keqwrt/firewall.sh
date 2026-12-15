#!/bin/sh
# Applies or removes isolated nftables rules and policy routing for keqwrt.

RUN_DIR=/var/run/keqwrt
XRAY_BIN=/var/run/keqwrt/core/xray
STATE_FILE=/etc/keqwrt/state.json
HW_SAVE=/etc/keqwrt/hw_offload_paused
LEGACY_HW_SAVE=/var/run/keqwrt/saved_hw_offload

pause_hw_offload() {
	[ "${KEQWRT_FROM_RELOAD:-0}" = "1" ] && return 0
	command -v uci >/dev/null 2>&1 || return 0
	HW=$(uci -q get firewall.@defaults[0].flow_offloading_hw)
	if [ "$HW" = "1" ]; then
		mkdir -p /etc/keqwrt || return 1
		echo "1" > "$HW_SAVE" || return 1
		uci -q set firewall.@defaults[0].flow_offloading_hw='0' || return 1
		uci -q commit firewall || return 1
		/etc/init.d/firewall reload >/dev/null 2>&1 || fw4 reload >/dev/null 2>&1 || return 1
		logger -t keqwrt "paused hardware flow offloading while VPN is active" || true
	fi
}

restore_hw_offload() {
	if [ ! -f "$HW_SAVE" ] && [ ! -f "$LEGACY_HW_SAVE" ]; then
		return 0
	fi
	# Do not lose the saved setting if a commit or reload needs to be retried.
	command -v uci >/dev/null 2>&1 || return 1
	uci -q set firewall.@defaults[0].flow_offloading_hw='1' || return 1
	uci -q commit firewall || return 1
	/etc/init.d/firewall reload >/dev/null 2>&1 || fw4 reload >/dev/null 2>&1 || return 1
	rm -f "$HW_SAVE" "$LEGACY_HW_SAVE" || return 1
	logger -t keqwrt "restored hardware flow offloading" || true
}

# Other packages can have unrelated routes in the same numeric table.
remove_policy() {
	ip "$1" rule del fwmark 0x1 lookup 100 priority 100 2>/dev/null || return 0
	ip "$1" route del local "$2" dev lo table 100 2>/dev/null || true
}

install_policy() {
	remove_policy "$1" "$2"
	ip "$1" route add local "$2" dev lo table 100 || return 1
	ip "$1" rule add fwmark 0x1 lookup 100 priority 100 && return 0
	ip "$1" route del local "$2" dev lo table 100 2>/dev/null || true
	return 1
}

clean_rules() {
	nft delete table inet keqwrt 2>/dev/null || true
	remove_policy -4 0.0.0.0/0
	remove_policy -6 ::/0
}

flush_wan_conntrack() {
	[ "${KEQWRT_FLUSH_CONNTRACK:-0}" = "1" ] || return 0
	if command -v conntrack >/dev/null 2>&1; then
		conntrack -D -p udp --dport 443 >/dev/null 2>&1 || true
	fi
}

local_v4_addrs() {
	ip -4 -o addr show 2>/dev/null | awk '{sub(/\/.*/, "", $4); if ($4 != "127.0.0.1") printf ", %s", $4}'
}

local_v6_addrs() {
	ip -6 -o addr show scope global 2>/dev/null | awk '{sub(/\/.*/, "", $4); if ($4 != "" && $4 != "::1") printf ", %s/128", $4}'
}

detect_wan_dev() {
	DEV=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
	[ -z "$DEV" ] && DEV=$(uci -q get network.wan.device 2>/dev/null)
	printf '%s' "$DEV"
}

apply_rules() {
	[ -x "$XRAY_BIN" ] || return 1
	# A failed or empty ctl response is not an explicit request to stop.
	VPN_ON=
	vars=$("$XRAY_BIN" ctl firewall-vars -state "$STATE_FILE" 2>/dev/null) || return 1
	eval "$vars" || return 1
	if [ "$VPN_ON" = "0" ]; then
		clean_rules
		restore_hw_offload || return 1
		return 0
	fi
	[ "$VPN_ON" = "1" ] && [ -n "$TPROXY_PORT" ] && [ -n "$DEV_PROXY_PORT" ] &&
		[ -n "$DNS_PORT" ] && [ -n "$FWMARK" ] || return 1

	MODE="tproxy"
	if [ -f "$RUN_DIR/mode" ]; then
		MODE=$(cat "$RUN_DIR/mode") || return 1
		case "$MODE" in tproxy|redirect) ;; *) return 1 ;; esac
	fi
	pause_hw_offload || return 1
	EXTRA_LOCAL=$(local_v4_addrs)
	EXTRA_LOCAL6=$(local_v6_addrs)
	WAN_DEV=$(detect_wan_dev)
	WAN_GUARD=""
	[ -n "$WAN_DEV" ] && WAN_GUARD="iifname \"$WAN_DEV\" return"

	DIRECT_MAC_RULE=""
	[ -n "${DIRECT_MACS:-}" ] && DIRECT_MAC_RULE="ether saddr { $DIRECT_MACS } return"
	DIRECT_RULE=""
	[ -n "$DIRECT_IPS" ] && DIRECT_RULE="ip saddr { $DIRECT_IPS } return"

	LAN4="ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }"
	DNS_CHAIN=""
	DNS_RETURN=""
	if [ "${HIJACK_DNS:-1}" = "1" ]; then
		# mangle runs before dstnat: reserve precisely the same DNS matches
		# for dns_hijack instead of assigning them to a TProxy socket first.
		DNS_RETURN="
		$LAN4 udp dport 53 return
		$LAN4 tcp dport 53 return"
		DNS_V6=""
		if [ "${IPV6_DISABLED:-0}" != "1" ]; then
			DNS_RETURN="$DNS_RETURN
		meta nfproto ipv6 udp dport 53 return
		meta nfproto ipv6 tcp dport 53 return"
			DNS_V6="
		meta nfproto ipv6 udp dport 53 redirect to :$DNS_PORT
		meta nfproto ipv6 tcp dport 53 redirect to :$DNS_PORT"
		fi
		DNS_CHAIN="
	chain dns_hijack {
		type nat hook prerouting priority dstnat - 5; policy accept;
		meta mark $FWMARK return
		iifname \"lo\" return
		$WAN_GUARD
		$DIRECT_MAC_RULE
		$DIRECT_RULE
		$LAN4 udp dport 53 redirect to :$DNS_PORT
		$LAN4 tcp dport 53 redirect to :$DNS_PORT
		$DNS_V6
	}"
	fi

	IPV6_FWD_GUARD=""
	if [ "${IPV6:-0}" != "1" ]; then
		IPV6_FWD_GUARD="meta nfproto ipv6 ip6 saddr != ::1/128 reject with icmpv6 type no-route"
	fi

	KS_RULE=""
	if [ "${KILLSWITCH:-1}" = "1" ]; then
		KS_V6=""
		if [ "${IPV6:-0}" = "1" ]; then
			KS_V6="meta nfproto ipv6 ip6 saddr != ::1/128 ip6 daddr != { ::1/128, fc00::/7, fe80::/10, ff00::/8 } reject with icmpv6 type no-route"
		fi
		KS_RULE="
		$DIRECT_MAC_RULE
		$DIRECT_RULE
		ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } ip daddr != @bypass_v4 reject
		$KS_V6"
	fi

	# Replace just our table in one nft transaction, even on first start.
	# Keep the old table and policy routes intact if nft rejects the batch.
	if [ "$MODE" = "tproxy" ]; then
		PROXY_MAC_RULE=""
		if [ -n "${PROXY_MACS:-}" ]; then
			PROXY_MAC_RULE="ether saddr { $PROXY_MACS } $LAN4 meta l4proto { tcp, udp } tproxy ip to 127.0.0.1:$DEV_PROXY_PORT meta mark set 0x1 accept"
		fi
		PROXY_DEV_RULE=""
		if [ -n "$PROXY_IPS" ]; then
			PROXY_DEV_RULE="ip saddr { $PROXY_IPS } meta l4proto { tcp, udp } tproxy ip to 127.0.0.1:$DEV_PROXY_PORT meta mark set 0x1 accept"
		fi
		PROXY_DEV_V6_RULE=""
		if [ "${IPV6:-0}" = "1" ] && [ -n "${PROXY_MACS:-}" ]; then
			PROXY_DEV_V6_RULE="ether saddr { $PROXY_MACS } meta nfproto ipv6 meta l4proto { tcp, udp } tproxy ip6 to [::1]:$DEV_PROXY_PORT meta mark set 0x1 accept"
		fi
		IPV6_TPROXY=""
		if [ "${IPV6:-0}" = "1" ]; then
			IPV6_TPROXY="meta nfproto ipv6 ip6 saddr != fe80::/10 meta l4proto { tcp, udp } tproxy ip6 to [::1]:$TPROXY_PORT meta mark set 0x1 accept"
		fi

		nft -f - <<EOF || return 1
add table inet keqwrt
delete table inet keqwrt
table inet keqwrt {
	set bypass_v4 {
		type ipv4_addr
		flags interval
		auto-merge
		elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 $EXTRA_LOCAL }
	}
$DNS_CHAIN
	chain divert {
		type filter hook prerouting priority mangle - 10; policy accept;
		meta l4proto { tcp, udp } socket transparent 1 meta mark set 0x1 accept
	}

	chain prerouting {
		type filter hook prerouting priority mangle; policy accept;
		meta mark $FWMARK return
		iifname "lo" return
		$WAN_GUARD
		ip daddr @bypass_v4 return
		ip6 daddr { ::1/128, fc00::/7, fe80::/10, ff00::/8 $EXTRA_LOCAL6 } return
		$DIRECT_MAC_RULE
		$DIRECT_RULE
		$DNS_RETURN
		$PROXY_MAC_RULE
		$PROXY_DEV_RULE
		$PROXY_DEV_V6_RULE
		ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } meta l4proto { tcp, udp } tproxy ip to 127.0.0.1:$TPROXY_PORT meta mark set 0x1 accept
		$IPV6_TPROXY
	}

	chain forward_guard {
		type filter hook forward priority filter - 5; policy accept;
		$IPV6_FWD_GUARD
		$KS_RULE
	}
}
EOF
		install_policy -4 0.0.0.0/0 || return 1
		if [ "${IPV6:-0}" = "1" ]; then
			install_policy -6 ::/0 || return 1
		else
			remove_policy -6 ::/0
		fi
	else
		PROXY_DEV_RED=""
		PROXY_MAC_RED=""
		if [ -n "${PROXY_MACS:-}" ]; then
			PROXY_MAC_RED="ether saddr { $PROXY_MACS } $LAN4 meta l4proto tcp redirect to :$DEV_PROXY_PORT"
		fi
		if [ -n "$PROXY_IPS" ]; then
			PROXY_DEV_RED="ip saddr { $PROXY_IPS } meta l4proto tcp redirect to :$DEV_PROXY_PORT"
		fi

		nft -f - <<EOF || return 1
add table inet keqwrt
delete table inet keqwrt
table inet keqwrt {
	set bypass_v4 {
		type ipv4_addr
		flags interval
		auto-merge
		elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 $EXTRA_LOCAL }
	}
$DNS_CHAIN
	chain redirect_tcp {
		type nat hook prerouting priority dstnat; policy accept;
		meta mark $FWMARK return
		iifname "lo" return
		$WAN_GUARD
		ip daddr @bypass_v4 return
		$DIRECT_MAC_RULE
		$DIRECT_RULE
		$PROXY_MAC_RED
		$PROXY_DEV_RED
		ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } meta l4proto tcp redirect to :$TPROXY_PORT
	}

	chain forward_guard {
		type filter hook forward priority filter - 5; policy accept;
		$IPV6_FWD_GUARD
		$KS_RULE
	}
}
EOF
		remove_policy -4 0.0.0.0/0
		remove_policy -6 ::/0
	fi

	flush_wan_conntrack
}

case "$1" in
	start|apply|reload)
		apply_rules || {
			logger -t keqwrt "could not apply firewall rules or policy routing"
			exit 1
		}
		;;
	stop)
		clean_rules
		restore_hw_offload || {
			logger -t keqwrt "could not restore hardware flow offloading; saved setting retained"
			exit 1
		}
		flush_wan_conntrack
		;;
	*)
		echo "usage: $0 <apply|stop>" >&2
		exit 1
		;;
esac

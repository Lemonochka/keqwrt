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
		mkdir -p /etc/keqwrt
		echo "1" > "$HW_SAVE"
		uci -q set firewall.@defaults[0].flow_offloading_hw='0'
		uci -q commit firewall
		/etc/init.d/firewall reload >/dev/null 2>&1 || fw4 reload >/dev/null 2>&1 || true
		logger -t keqwrt "paused hardware flow offloading while VPN is active"
	fi
}

restore_hw_offload() {
	if [ ! -f "$HW_SAVE" ] && [ ! -f "$LEGACY_HW_SAVE" ]; then
		return 0
	fi
	rm -f "$HW_SAVE" "$LEGACY_HW_SAVE"
	command -v uci >/dev/null 2>&1 || return 0
	uci -q set firewall.@defaults[0].flow_offloading_hw='1'
	uci -q commit firewall
	/etc/init.d/firewall reload >/dev/null 2>&1 || fw4 reload >/dev/null 2>&1 || true
	logger -t keqwrt "restored hardware flow offloading"
}

clean_rules() {
	nft delete table inet keqwrt 2>/dev/null || true
	ip rule del fwmark 0x1 lookup 100 2>/dev/null || true
	ip route flush table 100 2>/dev/null || true
	ip -6 rule del fwmark 0x1 lookup 100 2>/dev/null || true
	ip -6 route flush table 100 2>/dev/null || true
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
	eval "$("$XRAY_BIN" ctl firewall-vars -state "$STATE_FILE" 2>/dev/null)"
	if [ "${VPN_ON:-0}" != "1" ]; then
		clean_rules
		restore_hw_offload
		return 0
	fi

	pause_hw_offload
	clean_rules

	MODE="tproxy"
	[ -f "$RUN_DIR/mode" ] && MODE=$(cat "$RUN_DIR/mode")
	EXTRA_LOCAL=$(local_v4_addrs)
	EXTRA_LOCAL6=$(local_v6_addrs)
	WAN_DEV=$(detect_wan_dev)
	WAN_GUARD=""
	[ -n "$WAN_DEV" ] && WAN_GUARD="iifname \"$WAN_DEV\" return"

	DIRECT_MAC_RULE=""
	[ -n "${DIRECT_MACS:-}" ] && DIRECT_MAC_RULE="ether saddr { $DIRECT_MACS } return"
	DIRECT_RULE=""
	[ -n "$DIRECT_IPS" ] && DIRECT_RULE="ip saddr { $DIRECT_IPS } return"

	DNS_CHAIN=""
	if [ "${HIJACK_DNS:-1}" = "1" ]; then
		DNS_V6=""
		if [ "${IPV6_DISABLED:-0}" != "1" ]; then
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
		ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } udp dport 53 redirect to :$DNS_PORT
		ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } tcp dport 53 redirect to :$DNS_PORT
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

	if [ "$MODE" = "tproxy" ]; then
		ip rule add fwmark 0x1 lookup 100 priority 100
		ip route add local 0.0.0.0/0 dev lo table 100
		if [ "${IPV6:-0}" = "1" ]; then
			ip -6 rule add fwmark 0x1 lookup 100 priority 100 2>/dev/null || true
			ip -6 route add local ::/0 dev lo table 100 2>/dev/null || true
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

		nft -f - <<EOF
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
	else
		PROXY_DEV_RED=""
		if [ -n "$PROXY_IPS" ]; then
			PROXY_DEV_RED="ip saddr { $PROXY_IPS } meta l4proto tcp redirect to :$DEV_PROXY_PORT"
		fi

		nft -f - <<EOF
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
	fi

	flush_wan_conntrack
}

case "$1" in
	start|apply|reload)
		apply_rules
		;;
	stop)
		clean_rules
		restore_hw_offload
		flush_wan_conntrack
		;;
	*)
		echo "usage: $0 <apply|stop>" >&2
		exit 1
		;;
esac

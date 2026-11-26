#!/bin/sh
set -eu

INITIAL_VPN=$(ubus call luci.keqwrt poll_status | jsonfilter -e '@.vpnOn')
MODE_INITIAL=$(cat /var/run/keqwrt/mode 2>/dev/null || echo tproxy)

cleanup() {
	kill -CONT $(pidof xray) 2>/dev/null || true
	rm -f /tmp/keqwrt-smoke-dns.bin
	echo "$MODE_INITIAL" > /var/run/keqwrt/mode
	/usr/libexec/keqwrt/firewall.sh apply >/dev/null 2>&1 || true
	if [ "$INITIAL_VPN" != "true" ]; then
		ubus call luci.keqwrt toggle_vpn '{"on":false}' >/dev/null 2>&1 || true
	fi
}
trap cleanup EXIT INT TERM

fail() {
	echo "FAIL: $*" >&2
	exit 1
}

ubus list luci.keqwrt >/dev/null || fail "luci.keqwrt RPC is unavailable"
[ -x /var/run/keqwrt/core/xray ] || fail "xray is not mounted"
VPN_ON=$(ubus call luci.keqwrt toggle_vpn '{"on":true}' | jsonfilter -e '@.state.vpnOn')
[ "$VPN_ON" = "true" ] || fail "VPN did not turn on"

i=0
while [ "$i" -lt 30 ]; do
	RUNNING=$(ubus call luci.keqwrt poll_status | jsonfilter -e '@.live.running')
	[ "$RUNNING" = "true" ] && break
	sleep 1
	i=$((i + 1))
done
[ "$RUNNING" = "true" ] || fail "xray did not start"
echo "PASS: RPC and xray startup"

EXPECTED_PINGS=$(ubus call luci.keqwrt get_overview | jsonfilter -e '@.state.subs[*].servers[*].id' | wc -l)
[ "$EXPECTED_PINGS" -gt 0 ] || fail "no servers configured"
PINGS=$(ubus call luci.keqwrt ping_servers '{"subId":""}' | jsonfilter -e '@.state.subs[*].servers[*].ping')
PING_COUNT=$(printf '%s\n' "$PINGS" | wc -l)
[ "$PING_COUNT" -eq "$EXPECTED_PINGS" ] || fail "ping results are missing for some servers"
if printf '%s\n' "$PINGS" | grep -qv '^[1-9][0-9]*$'; then
	fail "one or more servers did not answer through their tunnels"
fi
echo "PASS: all $PING_COUNT proxy pings"
printf '%s\n' "$PINGS"

[ -x /tmp/keqwrt-dnsprobe ] || fail "DNS probe is not installed"
DNS_ANSWERS=$(/tmp/keqwrt-dnsprobe 127.0.0.1:1053 example.com) || fail "DNS query through xray failed"
[ "$DNS_ANSWERS" -gt 0 ] 2>/dev/null || fail "DNS returned no A records"
echo "PASS: DNS query through xray ($DNS_ANSWERS A records)"

nft list chain inet keqwrt forward_guard | grep -q 'ip daddr != @bypass_v4 reject' || fail "TProxy kill switch is missing"
echo "PASS: TProxy kill switch"

echo redirect > /var/run/keqwrt/mode
/usr/libexec/keqwrt/firewall.sh apply
nft list chain inet keqwrt forward_guard | grep -q 'ip daddr != @bypass_v4 reject' || fail "redirect kill switch is missing"
echo "$MODE_INITIAL" > /var/run/keqwrt/mode
/usr/libexec/keqwrt/firewall.sh apply
echo "PASS: redirect kill switch"

echo "ALL ROUTER SMOKE CHECKS PASSED"

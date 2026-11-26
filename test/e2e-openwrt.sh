#!/usr/bin/env bash
# End-to-end verification in WSL:
# 1. Validates LuCI JS syntax and POSIX shell syntax of all OpenWrt scripts.
# 2. Builds all 5 router architectures + squashfs + .ipk + universal bundles.
# 3. Verifies 4-protocol bench (VLESS raw+Reality, VLESS XHTTP+Reality, Hysteria2, AmneziaWG 2.0)
#    on both amd64 and emulated mipsle.
# 4. Runs live keqwrt RPC + control socket + routing + DNS NXDOMAIN block test.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "=== [1/4] Checking shell & JS syntax ==="
for shf in openwrt/install.sh \
           openwrt/files/etc/init.d/keqwrt \
           openwrt/files/etc/uci-defaults/99-keqwrt \
           openwrt/files/usr/libexec/keqwrt/firewall.sh \
           openwrt/files/usr/libexec/rpcd/luci.keqwrt; do
	sed -i 's/\r$//' "$shf"
	sh -n "$shf"
	echo "  sh -n OK: $shf"
done

NODE_BIN="$(command -v node 2>/dev/null || true)"
if [ -n "$NODE_BIN" ] && [ "${NODE_BIN#/mnt/}" = "$NODE_BIN" ]; then
	node --check openwrt/files/www/luci-static/resources/view/keqwrt.js
	echo "  node --check OK: keqwrt.js"
fi

if command -v nft >/dev/null 2>&1; then
	nft -c -f - <<'NFTEOF'
table inet keqwrt {
	set bypass_v4 {
		type ipv4_addr
		flags interval
		auto-merge
		elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4, 192.168.1.1, 85.140.1.2 }
	}
	chain dns_hijack {
		type nat hook prerouting priority dstnat - 5; policy accept;
		meta mark 0xff return
		iifname "lo" return
		ether saddr { aa:bb:cc:dd:ee:ff } return
		ip saddr { 192.168.1.33 } return
		ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } udp dport 53 redirect to :1053
		ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } tcp dport 53 redirect to :1053
		meta nfproto ipv6 udp dport 53 redirect to :1053
		meta nfproto ipv6 tcp dport 53 redirect to :1053
	}
	chain redirect_tcp {
		type nat hook prerouting priority dstnat; policy accept;
		meta mark 0xff return
		iifname "lo" return
		ip daddr @bypass_v4 return
		ether saddr { aa:bb:cc:dd:ee:ff } return
		ip saddr { 192.168.1.33 } return
		ip saddr { 192.168.1.40 } meta l4proto tcp redirect to :12346
		ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } meta l4proto tcp redirect to :12345
	}
	chain forward_guard {
		type filter hook forward priority filter - 5; policy accept;
		ether saddr { aa:bb:cc:dd:ee:ff } return
		ip saddr { 192.168.1.33 } return
		ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } ip daddr != @bypass_v4 reject
		meta nfproto ipv6 ip6 saddr != ::1/128 ip6 daddr != { ::1/128, fc00::/7, fe80::/10, ff00::/8 } reject with icmpv6 type no-route
	}
}
NFTEOF
	echo "  nft -c OK: firewall ruleset syntax"
fi

echo "=== [2/4] Building packages for all 5 architectures ==="
sed -i 's/\r$//' build.sh pack.sh openwrt/build-packages.sh test/run.sh
SKIP_BUILD="${SKIP_BUILD:-0}" bash openwrt/build-packages.sh arm64 armv7 mipsle mips amd64

# Verify .ipk structure
VER="$(tr -d ' \r\n' < VERSION)"
TMP_IPK="$(mktemp -d)"
trap 'rm -rf "$TMP_IPK"' EXIT
tar -xzf "dist/luci-app-keqwrt_${VER}_all.ipk" -C "$TMP_IPK"
test -f "$TMP_IPK/debian-binary" && test -f "$TMP_IPK/control.tar.gz" && test -f "$TMP_IPK/data.tar.gz"
echo "  .ipk structure verified"

echo "=== [3/4] Running 4-protocol tunnel bench (amd64 + mipsle QEMU) ==="
[ -x "$ROOT/bin/full-amd64" ] || BUILD_FULL=1 bash "$ROOT/build.sh" amd64
( cd test && BLOB_MB=8 bash run.sh ../bin/lite-amd64 ../bin/lite-mipsle )

echo "=== [4/4] Live keqwrt ctl + daemon + DNS & routing integration test ==="
E2E_DIR="$(mktemp -d)"
cleanup_e2e() {
	rc=$?
	if [ "$rc" -ne 0 ]; then
		echo "=== xray server log ==="
		cat "$E2E_DIR/srv.log" 2>/dev/null || true
		echo "=== keqwrt client log ==="
		cat "$E2E_DIR/cli.log" 2>/dev/null || true
	fi
	[ -n "${SRV_PID:-}" ] && kill "$SRV_PID" 2>/dev/null || true
	[ -n "${CLI_PID:-}" ] && kill "$CLI_PID" 2>/dev/null || true
	[ -n "${WEB_PID:-}" ] && kill "$WEB_PID" 2>/dev/null || true
	rm -rf "$E2E_DIR" "$TMP_IPK"
	return "$rc"
}
trap cleanup_e2e EXIT

IP=$(hostname -I | awk '{print $1}')
sed "s#__DIR__#$ROOT/test#g" "$ROOT/test/server.json" > "$E2E_DIR/server.json"
"$ROOT/bin/full-amd64" run -c "$E2E_DIR/server.json" >"$E2E_DIR/srv.log" 2>&1 &
SRV_PID=$!

mkdir -p "$E2E_DIR/www"
printf 'keqwrt-e2e-ok\n' > "$E2E_DIR/www/ok.txt"
python3 -m http.server 18080 --bind 127.0.0.1 -d "$E2E_DIR/www" >/dev/null 2>&1 &
WEB_PID=$!
sleep 1.2

STATE="$E2E_DIR/state.json"
LISTS="$E2E_DIR/lists"
SOCK="$E2E_DIR/ctl.sock"
CONF="$E2E_DIR/config.pb"
XRAY="$ROOT/bin/lite-amd64"

# Add VLESS Reality server via ctl
cat > "$E2E_DIR/st_init.json" <<EOF
{
  "vpnOn": true,
  "auto": false,
  "finalOut": "proxy",
  "dnsProxy": "1.1.1.1",
  "dnsDirect": "77.88.8.8",
  "hijackDns": true,
  "killswitch": true,
  "ipv6": false,
  "presets": [
    {"id":"refilter","name":"Заблокировано в РФ (Re-filter)","on":true},
    {"id":"ru","name":"Российские сайты","on":true},
    {"id":"ads","name":"Реклама и трекеры","on":true}
  ],
  "rules": [],
  "subs": [{
    "id": "manual",
    "name": "Вручную",
    "servers": [{
      "id": "n_test",
      "name": "Финляндия",
      "flag": "FI",
      "proto": "VLESS",
      "address": "127.0.0.1",
      "port": 4433,
      "uuid": "5c7bd1be-afa2-47a6-ace3-e2ba79625a39",
      "flow": "xtls-rprx-vision",
      "encryption": "none",
      "transport": "tcp",
      "security": "reality",
      "sni": "www.microsoft.com",
      "fp": "chrome",
      "pbk": "XUTebPhnG_nc1Vmr-n9qSQmBLgMxJIcBkLvGY1X1uEk",
      "sid": "6ba85179e30d4fc2"
    }]
  }],
  "serverId": "n_test"
}
EOF
cp "$E2E_DIR/st_init.json" "$STATE"

"$XRAY" ctl compile -state "$STATE" -lists "$LISTS" -out "$CONF" -redirect
"$XRAY" -c "$CONF" -sock "$SOCK" -state "$STATE" -lists "$LISTS" >"$E2E_DIR/cli.log" 2>&1 &
CLI_PID=$!
sleep 1.2

# 1) Fetch through running daemon's /fetch endpoint (proves VLESS Reality tunnel + stats + tracker!)
FETCH_OUT=$(python3 - "$SOCK" <<'PY'
import socket, urllib.parse
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(__import__('sys').argv[1])
req = "GET /fetch?url=" + urllib.parse.quote("http://127.0.0.1:18080/ok.txt") + " HTTP/1.0\r\nHost: unix\r\n\r\n"
s.sendall(req.encode())
data = b""
while True:
    chunk = s.recv(4096)
    if not chunk: break
    data += chunk
print(data.decode(errors="ignore").splitlines()[-1])
PY
)
[ "$FETCH_OUT" = "keqwrt-e2e-ok" ] || { echo "tunnel fetch failed: $FETCH_OUT"; cat "$E2E_DIR/cli.log"; exit 1; }
echo "  Tunnel fetch via VLESS Reality: OK ($FETCH_OUT)"

# 2) Check DNS NXDOMAIN blocking on port 1053 for mc.yandex.ru (Ads preset)
RCODE=$(python3 - <<'PY'
import socket, struct
# Minimal DNS A query for mc.yandex.ru (txid 0x1234)
q = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x02mc\x06yandex\x02ru\x00\x00\x01\x00\x01'
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
s.sendto(q, ('127.0.0.1', 1053))
resp, _ = s.recvfrom(512)
flags = struct.unpack('!H', resp[2:4])[0]
print(flags & 0x0f)
PY
)
[ "$RCODE" = "3" ] || { echo "expected NXDOMAIN (3) for blocked ad domain, got rcode=$RCODE"; exit 1; }
echo "  DNS ad-block NXDOMAIN on port 1053: OK (rcode=3)"

# 3) Check live /status & /connections telemetry over Unix socket
STAT_JSON=$(python3 - "$SOCK" <<'PY'
import socket, json, sys
def get(path):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sys.argv[1])
    s.sendall(f"GET {path} HTTP/1.0\r\nHost: unix\r\n\r\n".encode())
    raw = b""
    while True:
        c = s.recv(4096)
        if not c: break
        raw += c
    body = raw.split(b"\r\n\r\n", 1)[1]
    return json.loads(body)
st = get("/status")
conns = get("/connections")
chk = get("/check-domain?q=youtube.com")
assert st["running"] is True and st["rxTotal"] > 0, f"bad status: {st}"
assert isinstance(conns, list), f"bad connections response: {conns}"
assert chk.get("verdict") == "proxy", f"bad check-domain response: {chk}"
print(f"rxTotal={st['rxTotal']} txTotal={st['txTotal']} trackedConns={len(conns)} checkDomain={chk['verdict']}")
PY
)
test -f "$E2E_DIR/poll.json" || { echo "missing RAM poll.json snapshot"; exit 1; }
echo "  Daemon live stats, RAM snapshot & connections endpoint: OK ($STAT_JSON)"

echo "=== ALL E2E CHECKS PASSED ==="

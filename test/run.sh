#!/usr/bin/env bash
# Local bench: VLESS raw+Reality+Vision, VLESS XHTTP+Reality, Hysteria2, AmneziaWG.
# Run inside WSL from test/:
#   bash run.sh ../bin/lite-amd64 ../bin/lite-mipsle ...
# Server = full xray (amd64, same patched tree). Every client binary gets the
# same client.pb and must carry a file intact through each protocol.
# Env: BLOB_MB (default 32), NEG=1 also checks that AWG without the
# obfuscation params is rejected by the AWG server.
set -u
cd "$(dirname "$0")"
SERVER=../bin/full-amd64
BLOB_MB=${BLOB_MB:-32}
chmod +x ../bin/* 2>/dev/null
IP=$(hostname -I | awk '{print $1}')

sed "s/__IP__/$IP/g" client.json > client.run.json
sed "s#__DIR__#$PWD#g" server.json > server.run.json
$SERVER convert pb -outpbfile client.pb client.run.json >/dev/null 2>&1 || { echo "convert failed"; exit 1; }
python3 - <<'EOF'
import json
c = json.load(open("client.run.json"))
for o in c["outbounds"]:
    if o["protocol"] == "wireguard":
        o["settings"].pop("amnezia")
json.dump(c, open("client.noawg.json", "w"))
EOF
$SERVER convert pb -outpbfile client-noawg.pb client.noawg.json >/dev/null 2>&1

mkdir -p www
[ "$(stat -c %s www/blob 2>/dev/null)" = $((BLOB_MB << 20)) ] || head -c ${BLOB_MB}M /dev/urandom > www/blob
WANT=$(sha256sum www/blob | cut -c1-16)

python3 -m http.server 8000 --bind "$IP" -d www >/dev/null 2>&1 & HTTP=$!
$SERVER run -c server.run.json >server.log 2>&1 & SRV=$!
sleep 1.5
trap 'kill $HTTP $SRV 2>/dev/null' EXIT

fetch() { # port -> "OK 123.4" | "FAIL"
  local out sum speed
  out=$(curl -s --max-time "${2:-60}" -o /tmp/bench.out -w '%{speed_download}' "http://127.0.0.1:$1/blob")
  sum=$(sha256sum /tmp/bench.out 2>/dev/null | cut -c1-16)
  speed=$(awk -v s="$out" 'BEGIN{printf "%.0f", s/1048576}')
  [ "$sum" = "$WANT" ] && echo "OK ${speed}MB/s" || echo "FAIL"
  rm -f /tmp/bench.out
}

failed=0
printf '%-20s %-14s %-14s %-14s %-14s %s\n' binary vless-raw vless-xhttp hysteria2 amneziawg peakRSS
for bin in "$@"; do
  name=$(basename "$bin")
  case $name in
    *-arm64) run=(qemu-aarch64-static "$bin") ;;
    *-armv7) run=(qemu-arm-static "$bin") ;;
    *-mipsle) run=(qemu-mipsel-static "$bin") ;;
    *-mips) run=(qemu-mips-static "$bin") ;;
    *) run=("$bin") ;;
  esac
  cfg=client.pb; [ "$name" = full-amd64 ] && cfg=client.run.json
  "${run[@]}" -c $cfg >"client-$name.log" 2>&1 & CLI=$!
  sleep "${STARTUP_SLEEP:-2}"
  r1=$(fetch 10801); r2=$(fetch 10802); r3=$(fetch 10803); r4=$(fetch 10804)
  rss=$(awk '/VmHWM/{printf "%.1f MB", $2/1024}' /proc/$CLI/status 2>/dev/null)
  cpu=$(awk -v t="$(getconf CLK_TCK)" '{printf "%.2fs", ($14+$15)/t}' /proc/$CLI/stat 2>/dev/null)
  printf '%-20s %-14s %-14s %-14s %-14s %-10s cpu %s\n' "$name" "$r1" "$r2" "$r3" "$r4" "${rss:-?}" "${cpu:-?}"
  for result in "$r1" "$r2" "$r3" "$r4"; do
    [ "$result" = FAIL ] && failed=1
  done
  kill $CLI 2>/dev/null; wait $CLI 2>/dev/null
done

if [ "${NEG:-0}" = 1 ]; then
  bin=$1
  "$bin" -c client-noawg.pb >client-noawg.log 2>&1 & CLI=$!
  sleep 2
  r=$(fetch 10804 10)
  echo "negative: plain WG client vs AWG server -> $r (expected FAIL)"
  kill $CLI 2>/dev/null; wait $CLI 2>/dev/null
fi

[ "$failed" -eq 0 ]

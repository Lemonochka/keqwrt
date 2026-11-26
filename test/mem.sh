#!/usr/bin/env bash
# Memory behaviour of one xray-lite binary stored three ways:
#   plain - uncompressed file on ext4
#   sqfs  - inside a squashfs (xz, 1M blocks), loop-mounted, demand-paged
#   upx   - UPX-packed file
# Each client runs in its own cgroup with swap disabled (like a router), carries
# traffic over all 4 protocols, then the kernel is told to reclaim its memory
# (memory.reclaim). Run as root inside WSL from test/:  sudo bash mem.sh lite-amd64
set -u
cd "$(dirname "$0")"
N=${1:-lite-amd64}
SERVER=../bin/full-amd64
W=/tmp/xlite-mem; mkdir -p $W
IP=$(hostname -I | awk '{print $1}')

# --- prepare the three copies
cp ../bin/$N $W/plain; chmod +x $W/plain
cp ../bin-upx/$N $W/upx; chmod +x $W/upx
rm -rf $W/sqsrc $W/x.sqfs; mkdir -p $W/sqsrc $W/mnt; cp ../bin/$N $W/sqsrc/xray
mksquashfs $W/sqsrc $W/x.sqfs -comp xz -b 1M -Xdict-size 100% -noappend -quiet -all-root >/dev/null
mountpoint -q $W/mnt && umount $W/mnt
mount -t squashfs -o loop,ro $W/x.sqfs $W/mnt

# --- test configs + server (same as run.sh)
sed "s/__IP__/$IP/g" client.json > client.run.json
sed "s#__DIR__#$PWD#g" server.json > server.run.json
$SERVER convert pb -outpbfile client.pb client.run.json >/dev/null 2>&1
mkdir -p www; [ -f www/blob ] || head -c 32M /dev/urandom > www/blob
WANT=$(sha256sum www/blob | cut -c1-16)
python3 -m http.server 8000 --bind "$IP" -d www >/dev/null 2>&1 & HTTP=$!
$SERVER run -c server.run.json >server.log 2>&1 & SRV=$!
CG=/sys/fs/cgroup/xlite
trap 'kill $HTTP $SRV 2>/dev/null; umount $W/mnt 2>/dev/null; rmdir $CG 2>/dev/null' EXIT
sleep 1.5

grep -q memory /sys/fs/cgroup/cgroup.subtree_control || echo +memory > /sys/fs/cgroup/cgroup.subtree_control
traffic() { local ok=0; for p in 10801 10802 10803 10804; do
  [ "$(curl -s --max-time 60 http://127.0.0.1:$p/blob | sha256sum | cut -c1-16)" = "$WANT" ] && ok=$((ok+1)); done; echo "$ok/4"; }
mem() { awk '/^RssFile/{f=$2} /^RssAnon/{a=$2} END{printf "file %5.1f  anon %5.1f", f/1024, a/1024}' /proc/$1/status; }

printf '%-6s | %-24s | %-24s | %-24s | %s\n' how "after start" "after traffic" "after reclaim" "traffic again"
for how in ${ORDER:-sqfs upx plain}; do
  bin=$W/$how; [ $how = sqfs ] && bin=$W/mnt/xray
  sync; echo 3 > /proc/sys/vm/drop_caches          # cold start, like after boot
  mkdir -p $CG; echo 0 > $CG/memory.swap.max
  sh -c "echo \$\$ > $CG/cgroup.procs; exec env ${XENV:-} $bin -c client.pb ${XARGS:-}" >client-mem-$how.log 2>&1 & CLI=$!
  sleep 3; m1=$(mem $CLI)
  t1=$(traffic); m2=$(mem $CLI)
  echo 500M > $CG/memory.reclaim 2>/dev/null; sleep 0.5; m3=$(mem $CLI)
  t2=$(traffic)
  printf '%-6s | %-24s | %-24s | %-24s | %s, %s\n' $how "$m1" "$m2" "$m3" "$t1" "$t2"
  kill $CLI; wait $CLI 2>/dev/null; rmdir $CG
done
echo "(MB; file = pages backed by the binary file, kernel can drop and re-read them;"
echo " anon = Go heap/stacks + for UPX the unpacked binary, cannot be dropped without swap)"

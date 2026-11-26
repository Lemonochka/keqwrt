#!/usr/bin/env bash
# How big each binary is on flash: raw, gzip -9 (~jffs2 zlib / .ipk),
# xz -9 (~squashfs if baked into firmware), and UPX.
cd "$(dirname "$0")/.."
printf '%-20s %8s %8s %8s %8s\n' binary raw gzip xz upx
for n in "$@"; do
  f=bin/$n
  mb() { awk -v b="$1" 'BEGIN{printf "%.2f", b/1048576}'; }
  raw=$(stat -c %s "$f")
  gz=$(gzip -9c "$f" | wc -c)
  xzs=$(xz -9c "$f" | wc -c)
  upx=$(stat -c %s "bin-upx/$n" 2>/dev/null || echo 0)
  printf '%-20s %8s %8s %8s %8s\n' "$n" "$(mb $raw)" "$(mb $gz)" "$(mb $xzs)" "$(mb $upx)"
done

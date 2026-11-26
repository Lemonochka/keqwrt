#!/usr/bin/env bash
# On-flash size of one binary inside different demand-paged filesystems.
# Run inside WSL from test/:  bash fsimg.sh lite-mipsle lite-arm64 ...
cd "$(dirname "$0")/.."
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
mb() { awk -v b="$1" 'BEGIN{printf "%.2f", b/1048576}'; }
sz() { stat -c %s "$1"; }

printf '%-18s %6s | %7s %7s %7s %7s | %7s %7s %7s | %6s %6s | %5s\n' \
  binary raw sq-xz128 sq-xz256 sq-xz1M sq-zst1M ero-lzma ero-lzm1M ero-lz4hc jffs2z ubi-zst upx
for n in "$@"; do
  rm -rf "$W/src" "$W"/*.img; mkdir -p "$W/src"; cp "bin/$n" "$W/src/xray"
  q() { mksquashfs "$W/src" "$W/$1.img" -noappend -quiet -no-progress -all-root "${@:2}" >/dev/null 2>&1; mb $(sz "$W/$1.img"); }
  s1=$(q xz128 -comp xz -b 128K)
  s2=$(q xz256 -comp xz -b 256K)
  s3=$(q xz1m -comp xz -b 1M -Xdict-size 100%)
  s4=$(q zst1m -comp zstd -Xcompression-level 22 -b 1M)
  e() { mkfs.erofs "$@" "$W/e.img" "$W/src" >/dev/null 2>&1; mb $(sz "$W/e.img"); }
  e1=$(e -zlzma,level=9 -C 65536)
  e2=$(e -zlzma,level=9 -C 1048576)
  e3=$(e -zlz4hc,level=12 -C 65536)
  mkfs.jffs2 -r "$W/src" -o "$W/j.img" -e 64KiB -n -q -x lzo -x rtime >/dev/null 2>&1; j=$(mb $(sz "$W/j.img"))
  mkfs.ubifs -r "$W/src" -o "$W/u.img" -m 2048 -e 126976 -c 4096 -x zstd >/dev/null 2>&1; u=$(mb $(sz "$W/u.img"))
  upx=$(mb $(sz "bin-upx/$n" 2>/dev/null || echo 0))
  printf '%-18s %6s | %7s %7s %7s %7s | %7s %7s %7s | %6s %6s | %5s\n' \
    "$n" "$(mb $(sz bin/$n))" "$s1" "$s2" "$s3" "$s4" "$e1" "$e2" "$e3" "$j" "$u" "$upx"
done

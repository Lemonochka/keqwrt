#!/usr/bin/env bash
# Pack ./bin/* for flash. Run inside WSL/Linux.
#   bin-sqfs/<name>.sqfs  squashfs image (xz, 1M blocks) holding /xray.
#                         Demand-paged: only touched blocks are read and
#                         unpacked, and the kernel can drop them again.
#                         Recommended. Mount with: mount -t squashfs -o loop,ro
#   bin-upx/<name>        UPX-packed binary (unpacks fully into RAM at start).
# BLOCK=256K trades ~0.25 MB more flash for less kernel decompressor memory.
cd "$(dirname "$0")"
BLOCK=${BLOCK:-1M}
mkdir -p bin-sqfs bin-upx
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
for f in bin/*; do
  n=$(basename "$f")
  rm -rf "$T/src"; mkdir -p "$T/src"; cp "$f" "$T/src/xray"; chmod 755 "$T/src/xray"
  mksquashfs "$T/src" "bin-sqfs/$n.sqfs" -comp xz -b "$BLOCK" -Xdict-size 100% \
    -noappend -quiet -no-progress -all-root >/dev/null || echo "sqfs failed: $n"
  rm -f "bin-upx/$n"
  upx -q --lzma --best -o "bin-upx/$n" "$f" >/dev/null 2>&1 || echo "upx failed: $n"
done
printf '%-22s %7s %7s %7s\n' binary raw sqfs upx
for f in bin/*; do
  n=$(basename "$f")
  printf '%-22s %7.2f %7.2f %7.2f\n' "$n" "$(echo "$(stat -c %s "$f")/1048576" | bc -l)" \
    "$(echo "$(stat -c %s "bin-sqfs/$n.sqfs")/1048576" | bc -l)" "$(echo "$(stat -c %s "bin-upx/$n")/1048576" | bc -l)"
done

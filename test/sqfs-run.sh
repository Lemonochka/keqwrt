#!/usr/bin/env bash
# Mount bin-sqfs/<name>.sqfs like the router would and run the 4-protocol
# bench on the binary inside it. Root inside WSL from test/:
#   sudo bash sqfs-run.sh lite-mipsle lite-arm64
cd "$(dirname "$0")"
args=()
for n in "$@"; do
  m=/tmp/xlite-sq/mnt-$n; mkdir -p "$m"
  mountpoint -q "$m" || mount -t squashfs -o loop,ro "../bin-sqfs/$n.sqfs" "$m" || exit 1
  ln -sf "$m/xray" "/tmp/xlite-sq/$n"   # run.sh picks qemu by name suffix
  args+=("/tmp/xlite-sq/$n")
done
BLOB_MB=${BLOB_MB:-8} bash run.sh "${args[@]}"
rc=$?
for n in "$@"; do umount "/tmp/xlite-sq/mnt-$n"; done
exit "$rc"

#!/usr/bin/env bash
# Prepares xray-src/ from upstream Xray-core + tool/patches/xray-lite.patch + lite/.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="${XRAY_SRC_DIR:-$ROOT/xray-src}"
XRAY_REPO="https://github.com/XTLS/Xray-core.git"
XRAY_COMMIT="02cf0f60ea82848bb03d9879886cfbee386fd8e8"

if [ ! -d "$SRC/.git" ]; then
	echo "Fetching Xray-core ($XRAY_COMMIT)..."
	mkdir -p "$SRC"
	git -C "$SRC" init -q
	git -C "$SRC" remote add origin "$XRAY_REPO"
	git -C "$SRC" fetch --depth 1 origin "$XRAY_COMMIT"
	git -C "$SRC" checkout -q FETCH_HEAD
	git -C "$SRC" apply --whitespace=nowarn "$ROOT/tool/patches/xray-lite.patch"
fi

if [ -d "$ROOT/lite" ]; then
	rm -rf "$SRC/lite"
	cp -r "$ROOT/lite" "$SRC/lite"
fi

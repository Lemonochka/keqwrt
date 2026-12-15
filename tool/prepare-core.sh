#!/usr/bin/env bash
# Prepares xray-src/ from upstream Xray-core + tool/patches/xray-lite.patch + lite/.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="${XRAY_SRC_DIR:-$ROOT/xray-src}"
XRAY_REPO="https://github.com/XTLS/Xray-core.git"
XRAY_COMMIT="02cf0f60ea82848bb03d9879886cfbee386fd8e8"

PATCH="$ROOT/tool/patches/xray-lite.patch"
if [ ! -e "$SRC/.git" ]; then
	if [ -d "$SRC" ] && [ -n "$(find "$SRC" -mindepth 1 -maxdepth 1 -print -quit)" ]; then
		echo "Not an empty checkout directory: $SRC. Set XRAY_SRC_DIR to a fresh path." >&2
		exit 1
	fi
	echo "Fetching Xray-core ($XRAY_COMMIT)..."
	mkdir -p "$SRC"
	git -C "$SRC" init -q
	git -C "$SRC" remote add origin "$XRAY_REPO"
	git -C "$SRC" fetch --depth 1 origin "$XRAY_COMMIT"
	git -C "$SRC" checkout -q FETCH_HEAD
	git -C "$SRC" apply --whitespace=nowarn "$PATCH"
else
	# A failed fetch/apply also leaves .git behind. Never sync lite/ into
	# an incomplete or incompatible checkout, or reset local core edits.
	head="$(git -C "$SRC" rev-parse --verify HEAD 2>/dev/null || true)"
	if [ "$head" != "$XRAY_COMMIT" ] ||
		{ ! git -C "$SRC" apply --reverse --check --whitespace=nowarn "$PATCH" 2>/dev/null &&
		  ! git -C "$SRC" -c core.autocrlf=true apply --reverse --check --whitespace=nowarn "$PATCH"; }; then
		echo "Expected Xray-core $XRAY_COMMIT with xray-lite.patch in $SRC." >&2
		echo "Checkout left unchanged. Set XRAY_SRC_DIR to a fresh path." >&2
		exit 1
	fi
fi

if [ -d "$ROOT/lite" ]; then
	rm -rf "$SRC/lite"
	cp -r "$ROOT/lite" "$SRC/lite"
fi

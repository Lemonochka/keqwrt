#!/usr/bin/env bash
# Run after tool/prepare-core.sh. Only local Git objects and temporary copies;
# no downloads, edits to the real checkout or compilation.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BASE="${XRAY_SRC_DIR:-$ROOT/xray-src}"
PATCH="$ROOT/tool/patches/xray-lite.patch"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export XRAY_SRC_DIR="$tmp/core"
mkdir "$tmp/bin"
printf '#!/usr/bin/env sh\nexit 0\n' > "$tmp/bin/go"
chmod +x "$tmp/bin/go"
export PATH="$tmp/bin:$PATH"

assert_rejected() {
	local stage="$1" script
	for script in tool/prepare-core.sh build.sh; do
		if (cd "$tmp" && SYNC_LITE=1 BUILD_FULL=0 bash "$ROOT/$script" amd64) > "$tmp/output" 2>&1; then
			echo "$script accepted $stage" >&2
			exit 1
		fi
		[ "$(cat "$XRAY_SRC_DIR/lite/local.txt")" = untouched ] || {
			echo "$script modified the local copy ($stage)" >&2
			exit 1
		}
	done
	echo "PASS: $stage"
}

git init -q "$XRAY_SRC_DIR"
mkdir "$XRAY_SRC_DIR/lite"
echo untouched > "$XRAY_SRC_DIR/lite/local.txt"
assert_rejected "interrupted fetch"

git -C "$XRAY_SRC_DIR" fetch -q --depth 1 "$BASE" HEAD
git -C "$XRAY_SRC_DIR" checkout -q FETCH_HEAD
assert_rejected "clean core without the required patch"

git -C "$XRAY_SRC_DIR" apply --whitespace=nowarn "$PATCH"
bash "$ROOT/tool/prepare-core.sh"
cmp "$ROOT/lite/keqwrt/lists.go" "$XRAY_SRC_DIR/lite/keqwrt/lists.go"
echo "PASS: prepared checkout"

echo untouched > "$XRAY_SRC_DIR/lite/local.txt"
git -C "$XRAY_SRC_DIR" -c user.name=test -c user.email=test@example.invalid \
	commit -qm "different upstream revision" --allow-empty
assert_rejected "different upstream revision"

#!/usr/bin/env bash
# Exports tracked lite/ controller and tool/patches/xray-lite.patch from xray-src/.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/xray-src"

if [ ! -d "$SRC/.git" ]; then
	echo "xray-src git checkout not found" >&2
	exit 1
fi

mkdir -p "$ROOT/tool/patches"
rm -rf "$ROOT/lite"
cp -r "$SRC/lite" "$ROOT/lite"
find "$ROOT/lite" -type f \( -name '*.go' -o -name '*.md' \) -exec sed -i 's/\r$//' {} +

(
	cd "$SRC"
	UNTRACKED=()
	while IFS= read -r path; do
		[ -n "$path" ] && UNTRACKED+=("$path")
	done < <(git ls-files --others --exclude-standard | grep -v '^lite/' || true)

	cleanup() {
		if [ "${#UNTRACKED[@]}" -gt 0 ]; then
			git reset -q -- "${UNTRACKED[@]}" 2>/dev/null || true
		fi
	}
	trap cleanup EXIT

	if [ "${#UNTRACKED[@]}" -gt 0 ]; then
		git -c core.autocrlf=true add -N -- "${UNTRACKED[@]}"
	fi
	git -c core.autocrlf=true diff --binary HEAD -- . ':!lite' > "$ROOT/tool/patches/xray-lite.patch"
)

sed -i 's/\r$//' "$ROOT/tool/patches/xray-lite.patch"
echo "Exported lite/ and tool/patches/xray-lite.patch"

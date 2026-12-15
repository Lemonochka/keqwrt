#!/usr/bin/env bash
# Builds xray-lite (and full xray when FULL=1) into ./bin
# usage: ./build.sh [arch...]   (default: arm64 armv7 mipsle mips amd64)
set -euo pipefail
export GOTOOLCHAIN="${GOTOOLCHAIN:-go1.27.5}"

ROOT="$(cd "$(dirname "$0")" && pwd)"
SRC="${XRAY_SRC_DIR:-$ROOT/xray-src}"

if [ ! -e "$SRC/.git" ] || [ "${SYNC_LITE:-1}" = "1" ]; then
	XRAY_SRC_DIR="$SRC" bash "$ROOT/tool/prepare-core.sh"
fi

cd "$SRC"
OUT="$ROOT/bin"
mkdir -p "$OUT"
ARCHS=${*:-"arm64 armv7 mipsle mips amd64"}

# Everything a router client does not need. See lite/README.md.
LITE_TAGS="lite,nolua,noquic,notun,noech,nobrowserdialer,noroots"

EXTRA_LDFLAGS=""

PREBUILD_EACH_ARCH=""
PREBUILD_CLEANUP=""
if [ -f "$ROOT/.local/prebuild.sh" ]; then
	# shellcheck disable=SC1091
	source "$ROOT/.local/prebuild.sh"
fi
if [ -n "$PREBUILD_CLEANUP" ]; then
	trap "$PREBUILD_CLEANUP" EXIT
fi

b() { # name arch pkg tags [extra go build args]
  local name=$1 arch=$2 pkg=$3 tags=$4; shift 4
  local env=(CGO_ENABLED=0 GOOS=linux)
  case $arch in
    amd64) env+=(GOARCH=amd64) ;;
    arm64) env+=(GOARCH=arm64) ;;
    armv7) env+=(GOARCH=arm GOARM=7) ;;
    mipsle) env+=(GOARCH=mipsle GOMIPS=softfloat) ;;
    mips) env+=(GOARCH=mips GOMIPS=softfloat) ;;
  esac
  env "${env[@]}" go build -trimpath -tags "$tags" "$@" -ldflags "-s -w -buildid=${EXTRA_LDFLAGS}" -o "$OUT/$name-$arch" "$pkg"
}

for a in $ARCHS; do
  if [ -n "$PREBUILD_EACH_ARCH" ]; then
    "$PREBUILD_EACH_ARCH" "$a"
  fi
  if [ "${BUILD_FULL:-1}" = "1" ]; then
    b full "$a" ./main ""
  fi
  b lite "$a" ./lite/cmd/xray-lite "$LITE_TAGS"
  if [ "${BUILD_SMALL:-0}" = "1" ]; then
    b lite-small "$a" ./lite/cmd/xray-lite "$LITE_TAGS" -gcflags=all=-l
  fi
  echo "built $a"
done

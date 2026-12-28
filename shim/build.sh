#!/bin/sh
# Build open-vgpu's zero-CUDA-header memory virtualization shim (libopenvgpu.so).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
OUT="${1:-$HERE/build}"
UNAME_S=$(uname -s)
if [ -z "${CC:-}" ]; then
  if [ "$UNAME_S" = "Darwin" ] && command -v clang >/dev/null 2>&1; then
    CC=clang
  elif command -v gcc >/dev/null 2>&1; then
    CC=gcc
  else
    CC=cc
  fi
fi
mkdir -p "$OUT"

COMMON_FLAGS="-std=gnu11 -O2 -g -fPIC -fvisibility=hidden -Wall -Wextra -Wno-unused-parameter -fstack-protector-strong -Wformat -Wformat-security"

if [ "$UNAME_S" = "Darwin" ]; then
  $CC $COMMON_FLAGS -dynamiclib \
      -o "$OUT/libopenvgpu.so" "$HERE/openvgpu.c" -lpthread
else
  $CC $COMMON_FLAGS -shared -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 \
      -Wl,-Bsymbolic-functions -Wl,--no-undefined \
      -Wl,-z,relro,-z,now -Wl,-z,noexecstack \
      -o "$OUT/libopenvgpu.so" "$HERE/openvgpu.c" -ldl -lpthread
fi

if [ -f "$HERE/vgpu_test.c" ]; then
  $CC -std=gnu11 -O2 -Wall -fstack-protector-strong -Wformat -Wformat-security -o "$OUT/vgpu_test" "$HERE/vgpu_test.c" -ldl
fi
echo "built $OUT/libopenvgpu.so"

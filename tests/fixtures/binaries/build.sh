#!/usr/bin/env bash
# Rebuild the binary analysis fixture binaries (MIPS big-endian, musl, like the OpenWrt corpus).
#
# The built files are committed, so tests and CI need no compiler. This script records how
# they were made: zig 0.17.1 (SHA-256-checked tarball) run inside a pinned container, with
# our own C sources only. Run from the repo root: tests/fixtures/binaries/build.sh
set -euo pipefail

ZIG_VERSION=0.17.1
ZIG_SHA256=3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a
ZIG_URL="https://ziglang.org/download/${ZIG_VERSION}/zig-x86_64-linux-${ZIG_VERSION}.tar.xz"
IMAGE=python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

here=$(cd "$(dirname "$0")" && pwd)
tools="${FIRMSIFT_DATA:-$HOME/firmsift-data}/tools"
tarball="$tools/zig-${ZIG_VERSION}.tar.xz"
mkdir -p "$tools"
if [ ! -d "$tools/zig-${ZIG_VERSION}" ]; then
  curl -fsSL --proto '=https' -o "$tarball.part" "$ZIG_URL"
  echo "${ZIG_SHA256}  $tarball.part" | sha256sum -c -
  mv "$tarball.part" "$tarball"
  mkdir "$tools/zig-${ZIG_VERSION}"
  tar -xJf "$tarball" -C "$tools/zig-${ZIG_VERSION}" --strip-components=1
fi

docker run --rm --network none --user "$(id -u):$(id -g)" \
  -e ZIG_GLOBAL_CACHE_DIR=/tmp/zig-cache -e ZIG_LOCAL_CACHE_DIR=/tmp/zig-cache \
  --mount "type=bind,src=$tools/zig-${ZIG_VERSION},dst=/zig,readonly" \
  --mount "type=bind,src=$here,dst=/work" \
  -w /work "$IMAGE" sh -euc '
    CC="/zig/zig cc -target mips-linux-musleabi -O1 -g0 -fno-builtin -fno-inline-functions -fPIC"
    $CC -shared -Wl,-soname,libcg.so -o libcg.so src/libcg.c
    $CC -o callgraph src/callgraph.c -L. -lcg -Wl,-rpath,/usr/lib
    python3 -I sstrip.py callgraph callgraph.sstripped
    python3 -I sstrip.py libcg.so libcg.sstripped.so
    /zig/zig version
  '
sha256sum "$here"/callgraph "$here"/callgraph.sstripped "$here"/libcg.so "$here"/libcg.sstripped.so

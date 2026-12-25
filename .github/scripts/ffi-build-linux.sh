#!/usr/bin/env bash
# Build and smoke-test a Linux target of sawabona-proof-ffi inside manylinux_2_28.
#
#   bash .github/scripts/ffi-build-linux.sh x86_64-unknown-linux-gnu
#   bash .github/scripts/ffi-build-linux.sh aarch64-unknown-linux-gnu
#
# The same command runs in CI and on a developer machine with Docker. The image
# architecture must match the host's: aarch64 builds on an arm64 host (the
# ubuntu-24.04-arm runner), x86_64 on an x86_64 one; nothing is emulated.
#
# Why a container: a shared object links against the glibc it was built on and
# refuses to load on an older one. manylinux_2_28 (AlmaLinux 8, glibc 2.28) sets
# the floor at glibc 2.28: Debian 10+, Ubuntu 18.10+, RHEL/Alma/Rocky 8+,
# Fedora 29+, Amazon Linux 2023. ffi-smoke.sh fails the build if any symbol
# needs a newer glibc than that.
set -euo pipefail

target=${1:?usage: ffi-build-linux.sh <x86_64|aarch64>-unknown-linux-gnu}
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)

# Pinned by digest: a rebuilt `latest` must not change what a tag produces.
case "$target" in
  x86_64-unknown-linux-gnu)
    image=quay.io/pypa/manylinux_2_28_x86_64@sha256:bebc4d849e2a03ded5255f6ab2bc20accf34e892eb2f2e5d9d8341acf8836058 ;;
  aarch64-unknown-linux-gnu)
    image=quay.io/pypa/manylinux_2_28_aarch64@sha256:d2196af56918e44fe6bac0940fd5b8eeb5ca320fa0e451b1eb314780f7516ace ;;
  *) echo "not a Linux target this script builds: $target" >&2; exit 1 ;;
esac

# Runs as the invoking user so the tree it writes stays theirs. Rootless Docker
# already maps container root to the invoking user, and there --user would
# map to a stranger instead, so it is passed only to a rootful daemon (the
# GitHub runners'). Rust lives in the container's /tmp; the target directory is
# separate from the host's, because build scripts and proc-macros compiled
# against the host glibc would otherwise be reused and fail to load inside
# the container.
user_args=(--user "$(id -u):$(id -g)")
if docker info --format '{{join .SecurityOptions " "}}' 2>/dev/null | grep -q rootless; then
  user_args=()
fi
docker run --rm \
  ${user_args[@]+"${user_args[@]}"} \
  -v "$root:/work" -w /work \
  -e HOME=/tmp/home \
  -e CARGO_HOME=/tmp/cargo \
  -e RUSTUP_HOME=/tmp/rustup \
  -e CARGO_TARGET_DIR=/work/target/ffi-manylinux \
  -e FFI_GLIBC_MAX=2.28 \
  -e CARGO_TERM_COLOR="${CARGO_TERM_COLOR:-auto}" \
  "$image" \
  bash -c 'set -euo pipefail
    mkdir -p "$HOME"
    bash .github/scripts/ffi-build.sh "$1"
    bash .github/scripts/ffi-smoke.sh "target/ffi-dist/stage/$1"' _ "$target"

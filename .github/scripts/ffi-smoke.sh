#!/usr/bin/env bash
# Smoke-test a staged sawabona-proof-ffi archive tree on Linux, macOS, or
# Windows with a MinGW toolchain (x86_64-pc-windows-gnu, under Git Bash).
#
#   bash .github/scripts/ffi-smoke.sh target/ffi-dist/stage/<target>
#
# Compiles sawabona-proof-ffi/smoke/smoke.c against the tree's include/ and
# links it twice, the way an SDK would: once against the static library plus
# the system libraries lib/native-static-libs.txt lists, once against the
# shared library alone. Both binaries run the known-answer vectors. It also
# checks the shared library exports exactly the header's functions and, on
# Linux, needs no glibc newer than $FFI_GLIBC_MAX when that is set.
#
# The MSVC target has its own steps in ffi-release.yml (cl.exe, under vcvars).
#
# FFI_SMOKE_OS=windows forces the MinGW branch (to run it from Linux with
# CC=x86_64-w64-mingw32-gcc OBJDUMP=x86_64-w64-mingw32-objdump where .exe files
# can be started); OBJDUMP defaults to objdump.
set -euo pipefail

stage=${1:?usage: ffi-smoke.sh <staged archive dir>}
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
cc=${CC:-cc}
src=sawabona-proof-ffi/smoke/smoke.c
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# The functions include/sawabona_proof.h declares, sorted.
expected="sawabona_abi_version
sawabona_compute_proof_v2
sawabona_hmac_sha256
sawabona_proof_version
sawabona_sha256_hex
sawabona_string_free"

os=${FFI_SMOKE_OS:-$(uname -s)}
objdump=${OBJDUMP:-objdump}
exe=""
case "$os" in
  Linux)  shared=libsawabona_proof_ffi.so ;;
  Darwin) shared=libsawabona_proof_ffi.dylib ;;
  MINGW*|MSYS*|windows) os=windows; shared=sawabona_proof_ffi.dll; exe=.exe ;;
  *) echo "ffi-smoke.sh runs on Linux, macOS and Windows (MinGW)" >&2; exit 1 ;;
esac

# Word splitting is the point: the file is a linker argument list.
read -r -a native_libs < "$stage/lib/native-static-libs.txt"
echo "native-static-libs: ${native_libs[*]}"
# The file ships to SDK packagers verbatim: it must be a clean argument list.
allowed='^[A-Za-z0-9_.:/+= -]+$'
[[ "${native_libs[*]}" =~ $allowed ]] \
  || { echo "lib/native-static-libs.txt holds unexpected characters" >&2; exit 1; }

echo "== static: smoke.c + libsawabona_proof_ffi.a + native-static-libs"
"$cc" -std=c99 -Wall -Wextra -Werror -I"$stage/include" "$src" \
  "$stage/lib/libsawabona_proof_ffi.a" "${native_libs[@]}" -o "$work/smoke-static$exe"
"$work/smoke-static$exe"

echo "== shared: smoke.c + $shared (alone in its directory, so -l cannot pick the archive)"
mkdir "$work/shared"
cp "$stage/lib/$shared" "$work/shared/"
if [[ "$os" == windows ]]; then
  # -l finds the import library (.dll.a); the DLL is loaded from beside the exe.
  cp "$stage/lib/libsawabona_proof_ffi.dll.a" "$work/shared/"
  "$cc" -std=c99 -Wall -Wextra -Werror -I"$stage/include" "$src" \
    -L"$work/shared" -lsawabona_proof_ffi -o "$work/shared/smoke-shared.exe"
  "$work/shared/smoke-shared.exe"
else
  "$cc" -std=c99 -Wall -Wextra -Werror -I"$stage/include" "$src" \
    -L"$work/shared" -lsawabona_proof_ffi -Wl,-rpath,"$work/shared" -o "$work/smoke-shared"
  "$work/smoke-shared"
fi

echo "== linkage and exports"
case "$os" in
  Linux)
    readelf -d "$stage/lib/$shared" | grep -F 'SONAME' | grep -qF "[$shared]" \
      || { echo "SONAME is not $shared" >&2; readelf -d "$stage/lib/$shared"; exit 1; }
    readelf -d "$work/smoke-shared" | grep -F NEEDED | grep -qF "[$shared]" \
      || { echo "the shared smoke binary does not load $shared" >&2; exit 1; }
    if readelf -d "$work/smoke-static" | grep -F NEEDED | grep -qF sawabona; then
      echo "the static smoke binary still loads the shared library" >&2; exit 1
    fi
    exported=$(nm -D --defined-only "$stage/lib/$shared" | awk '$2 == "T" {print $3}' | sort)
    glibc_max=$(objdump -T "$stage/lib/$shared" | grep -o 'GLIBC_[0-9][0-9.]*' \
      | sed 's/GLIBC_//' | sort -uV | tail -n 1)
    echo "highest glibc symbol version required: $glibc_max"
    if [[ -n "${FFI_GLIBC_MAX:-}" ]]; then
      top=$(printf '%s\n%s\n' "$glibc_max" "$FFI_GLIBC_MAX" | sort -V | tail -n 1)
      [[ "$top" == "$FFI_GLIBC_MAX" ]] \
        || { echo "needs glibc $glibc_max, above the $FFI_GLIBC_MAX floor" >&2; exit 1; }
    fi
    ;;
  Darwin)
    otool -D "$stage/lib/$shared" | tail -n 1 | grep -qx "@rpath/$shared" \
      || { echo "install name is not @rpath/$shared" >&2; otool -D "$stage/lib/$shared"; exit 1; }
    otool -L "$work/smoke-shared" | grep -qF "@rpath/$shared" \
      || { echo "the shared smoke binary does not load @rpath/$shared" >&2; exit 1; }
    if otool -L "$work/smoke-static" | grep -qF sawabona; then
      echo "the static smoke binary still loads the shared library" >&2; exit 1
    fi
    exported=$(nm -gU "$stage/lib/$shared" | awk '$2 == "T" {print $3}' | sed 's/^_//' | sort)
    ;;
  windows)
    # objdump's output is taken whole first: grep -q stops reading at the
    # first match, and under pipefail the writer's SIGPIPE would fail the test.
    shared_imports=$("$objdump" -p "$work/shared/smoke-shared.exe")
    static_imports=$("$objdump" -p "$work/smoke-static.exe")
    grep -qF "DLL Name: $shared" <<<"$shared_imports" \
      || { echo "the shared smoke binary does not load $shared" >&2; exit 1; }
    if grep -qiF "DLL Name: sawabona" <<<"$static_imports"; then
      echo "the static smoke binary still loads the DLL" >&2; exit 1
    fi
    # The DLL needs nothing but Windows itself: no libgcc or winpthread DLL
    # a consumer would have to ship.
    deps=$("$objdump" -p "$stage/lib/$shared" | sed -n 's/^[[:space:]]*DLL Name: //p')
    echo "DLL imports: $(echo "$deps" | tr '\n' ' ')"
    if grep -qiE '^(libgcc|libwinpthread|libstdc)' <<<"$deps"; then
      echo "the DLL depends on a MinGW runtime DLL" >&2; exit 1
    fi
    exported=$("$objdump" -p "$stage/lib/$shared" \
      | sed -n '/\[Ordinal\/Name Pointer\] Table/,/^$/p' \
      | awk '/^[[:space:]]+\[ *[0-9]+\]/ {print $NF}' | sort)
    ;;
esac
if [[ "$exported" != "$expected" ]]; then
  echo "exported functions differ from the header:" >&2
  diff <(echo "$expected") <(echo "$exported") >&2 || true
  exit 1
fi
echo "exports: $(echo "$exported" | tr '\n' ' ')"
echo "smoke OK: $stage"

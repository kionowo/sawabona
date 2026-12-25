#!/usr/bin/env bash
# Build sawabona-proof-ffi for one target and stage the archive tree.
#
#   bash .github/scripts/ffi-build.sh <rust-target-triple>
#
# Runs on Linux (inside the manylinux container, see ffi-build-linux.sh), on
# macOS, and on Windows under Git Bash; x86_64-pc-windows-gnu (MinGW) is
# cross-compiled on Linux with mingw-w64. Leaves the archive tree in
# ${FFI_DIST:-target/ffi-dist}/stage/<target>:
#
#   include/sawabona_proof.h        the committed header the SDKs compile against
#   lib/                            shared + static library for the target
#   lib/native-static-libs.txt      what the static library needs at link time
#   LICENSE, NOTICE                 Apache-2.0, the crate's own
#
# The toolchain is the one rust-toolchain.toml pins, the same CI checks with.
set -euo pipefail

target=${1:?usage: ffi-build.sh <rust-target-triple>}
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
dist=${FFI_DIST:-target/ffi-dist}
stage="$dist/stage/$target"
crate_dir=sawabona-proof-ffi

channel=$(sed -n 's/^channel *= *"\([^"]*\)".*/\1/p' rust-toolchain.toml)
[[ -n "$channel" ]] || { echo "no channel in rust-toolchain.toml" >&2; exit 1; }

# The manylinux image carries no Rust; the GitHub macOS and Windows images do.
if ! command -v rustup >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --profile minimal --default-toolchain none --no-modify-path
  export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
fi
rustup toolchain install "$channel" --profile minimal --target "$target" --no-self-update
rustc --version

# No debug info, and symbols stripped from the shared library (its exported
# dynamic symbols stay: strip=symbols never touches .dynsym, the dylib export
# trie or the DLL export table). Set here rather than in Cargo.toml so the
# engine's own release profile is untouched.
#
# No LTO: the crate type list includes `rlib` (the KAT test links the crate as
# a Rust dependency), and cargo then passes no `-C lto` at all, so setting it
# would only claim an optimisation that does not happen.
export CARGO_PROFILE_RELEASE_DEBUG=0
export CARGO_PROFILE_RELEASE_STRIP=symbols

cargo build --release --locked -p sawabona-proof-ffi --target "$target"

# Re-link the crate itself (dependencies stay built) to ask rustc what the
# static library needs from the system, and on Linux to give the shared object
# a SONAME. Without one, a consumer that links the .so by path records that
# absolute build path in DT_NEEDED instead of the library's name.
extra=()
case "$target" in
  *-linux-*) extra=(-C "link-arg=-Wl,-soname,libsawabona_proof_ffi.so") ;;
esac
log="$dist/native-static-libs-$target.log"
mkdir -p "$dist"
# The touch forces the re-link even when a previous run left it fresh, so the
# note below is always printed.
touch "$crate_dir/src/lib.rs"
# Colour off: the workflow sets CARGO_TERM_COLOR=always, and rustc then wraps
# the note in ANSI escapes that end up inside the last library name
# (`msvcrt\e[0m`, `-lc\e[0m`), which no linker can find.
CARGO_TERM_COLOR=never cargo rustc --color never --release --locked \
  -p sawabona-proof-ffi --target "$target" --lib -- \
  --print native-static-libs ${extra[@]+"${extra[@]}"} 2>&1 | tee "$log"
# Escapes are stripped again here in case colour is forced some other way.
esc=$(printf '\033')
native_libs=$(sed -n 's/.*native-static-libs: //p' "$log" | tail -n 1 \
  | sed "s/${esc}\[[0-9;]*[A-Za-z]//g" | tr -d '\r')
[[ -n "$native_libs" ]] || { echo "rustc printed no native-static-libs note" >&2; exit 1; }
# A linker argument list: library names, flags, paths. Anything else (an
# escape that slipped through, a stray quote) fails here, not at link time.
allowed='^[A-Za-z0-9_.:/+= -]+$'
[[ "$native_libs" =~ $allowed ]] \
  || { echo "unexpected characters in native-static-libs: $(printf '%q' "$native_libs")" >&2; exit 1; }

out="${CARGO_TARGET_DIR:-target}/$target/release"
rm -rf "$stage"
mkdir -p "$stage/include" "$stage/lib"
cp "$crate_dir/include/sawabona_proof.h" "$stage/include/"
cp "$crate_dir/LICENSE" "$crate_dir/NOTICE" "$stage/"

case "$target" in
  *-linux-*)
    cp "$out/libsawabona_proof_ffi.so" "$out/libsawabona_proof_ffi.a" "$stage/lib/"
    # strip=symbols does not reach an archive: nothing links it here. The
    # standard library's objects also carry embedded LLVM bitcode (.llvmbc,
    # .llvmcmd), which only rustc's own cross-language LTO reads; a C, Go or
    # Ada linker ignores it, and it is most of the archive's size.
    strip --strip-debug --remove-section=.llvmbc --remove-section=.llvmcmd \
      "$stage/lib/libsawabona_proof_ffi.a"
    ;;
  *-apple-darwin)
    dylib="$stage/lib/libsawabona_proof_ffi.dylib"
    cp "$out/libsawabona_proof_ffi.dylib" "$out/libsawabona_proof_ffi.a" "$stage/lib/"
    strip -S "$stage/lib/libsawabona_proof_ffi.a"
    # rustc already names a cdylib @rpath/<file>; enforce it rather than
    # trust it. install_name_tool and strip both void the linker's ad-hoc
    # signature, and an arm64 Mac refuses to load an unsigned dylib, so it is
    # re-signed ad hoc last, whatever ran before.
    want="@rpath/libsawabona_proof_ffi.dylib"
    have=$(otool -D "$dylib" | tail -n 1)
    if [[ "$have" != "$want" ]]; then
      install_name_tool -id "$want" "$dylib"
    fi
    codesign --force --sign - "$dylib"
    codesign --verify --verbose "$dylib"
    otool -D "$dylib"
    ;;
  *-windows-msvc)
    # .dll, its import library (.dll.lib) and the static library (.lib).
    cp "$out/sawabona_proof_ffi.dll" "$out/sawabona_proof_ffi.dll.lib" \
       "$out/sawabona_proof_ffi.lib" "$stage/lib/"
    ;;
  *-windows-gnu)
    # MinGW, for Go's cgo and every other gcc or clang MinGW toolchain, which
    # cannot link the MSVC static library: the static library, the DLL and
    # its import library (.dll.a). The archive is stripped as on Linux, for
    # the same reasons; FFI_STRIP names the mingw-w64 strip when it is not
    # x86_64-w64-mingw32-strip.
    cp "$out/libsawabona_proof_ffi.a" "$out/sawabona_proof_ffi.dll" \
       "$out/libsawabona_proof_ffi.dll.a" "$stage/lib/"
    "${FFI_STRIP:-x86_64-w64-mingw32-strip}" --strip-debug \
      --remove-section=.llvmbc --remove-section=.llvmcmd \
      "$stage/lib/libsawabona_proof_ffi.a"
    ;;
  *)
    echo "unsupported target: $target" >&2
    exit 1
    ;;
esac

printf '%s\n' "$native_libs" > "$stage/lib/native-static-libs.txt"
echo "staged $stage:"
ls -l "$stage" "$stage/include" "$stage/lib"
echo "native-static-libs ($target): $native_libs"

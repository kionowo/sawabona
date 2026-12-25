# sawabona-proof-ffi 0.1.1

Prebuilt native libraries of the Sawabona proof kernel's C ABI, for the SDKs
that bind it from C, C++, Go, C#, Java and Ada. Same code, same byte-identical
proofs as the Rust, Python and TypeScript SDKs: this is `sawabona-proof` 0.1.0
(crates.io) behind a stable C interface, licensed Apache-2.0.

## What changed since 0.1.0

- **New archive: `x86_64-pc-windows-gnu` (MinGW).** For Go's cgo on Windows
  and any other gcc or clang MinGW toolchain, which cannot link the MSVC
  static library. It holds a MinGW static library (`libsawabona_proof_ffi.a`),
  the DLL and a MinGW import library (`libsawabona_proof_ffi.dll.a`).
- **Nothing else.** The five 0.1.0 archives are built from the same source
  with the same names (version aside), layout and contents rules. The kernel
  (`sawabona-proof` 0.1.0), the header, the six exported functions,
  `sawabona_abi_version()` = 2 and `sawabona_proof_version()` = 1 are
  unchanged.
- **Versioning rule amended** (see below): adding a target archive is a patch
  release.

## Artifact contract

### Versioning

- **Patch** (0.1.x): adding a target archive; rebuilding the same source.
- **Minor or major**: removing or renaming an archive or a library file,
  changing the archive layout, or changing the ABI (a function's parameter
  list, a removed function, a changed constant). A parameter-list change also
  bumps `sawabona_abi_version()` and the `_vN` suffix of that symbol, so a
  caller built against the old header fails to link instead of misbehaving.

### Archives

One archive per target, attached to this release:

| Target | Archive |
|---|---|
| Linux x86_64 (glibc) | `sawabona-proof-ffi-0.1.1-x86_64-unknown-linux-gnu.tar.gz` |
| Linux arm64 (glibc) | `sawabona-proof-ffi-0.1.1-aarch64-unknown-linux-gnu.tar.gz` |
| macOS x86_64 | `sawabona-proof-ffi-0.1.1-x86_64-apple-darwin.tar.gz` |
| macOS arm64 | `sawabona-proof-ffi-0.1.1-aarch64-apple-darwin.tar.gz` |
| Windows x86_64 (MSVC) | `sawabona-proof-ffi-0.1.1-x86_64-pc-windows-msvc.tar.gz` and `.zip` (same content) |
| Windows x86_64 (MinGW) **new** | `sawabona-proof-ffi-0.1.1-x86_64-pc-windows-gnu.tar.gz` and `.zip` (same content) |

Eight archives, plus `SHA256SUMS`: the SHA-256 of every archive, in
`sha256sum` format; check with `sha256sum -c SHA256SUMS --ignore-missing`.

The name pattern is `sawabona-proof-ffi-<version>-<rust target triple>.tar.gz`
(and `.zip` for the Windows targets). The release tag is
`sawabona-proof-ffi-v<version>`.

### Layout

Archives are **flat**: no top-level directory. `tar -xzf <archive> -C <dir>`
gives:

```
<dir>/include/sawabona_proof.h
<dir>/lib/<libraries, see below>
<dir>/lib/native-static-libs.txt
<dir>/LICENSE                       Apache-2.0
<dir>/NOTICE
```

`include/sawabona_proof.h` is byte-for-byte the committed
`sawabona-proof-ffi/include/sawabona_proof.h` at the tagged commit, the header
every SDK already copies. A test in the crate (`tests/header_matches_abi.rs`)
fails the build if it ever disagrees with what the library exports.

### Exported functions

Exactly these six, all `extern "C"`, all declared in `sawabona_proof.h` (the
release smoke test fails if a library exports anything else or anything less):

| Function | Purpose |
|---|---|
| `int sawabona_compute_proof_v2(...)` | the proof (and the optional GPV second factor) |
| `int sawabona_sha256_hex(...)` | SHA-256, lowercase hex |
| `int sawabona_hmac_sha256(...)` | HMAC-SHA256, lowercase hex |
| `uint8_t sawabona_proof_version(void)` | proof protocol version: `1` |
| `uint32_t sawabona_abi_version(void)` | ABI generation: `2` |
| `void sawabona_string_free(char *)` | frees every string the library returns |

Constants: `SAWABONA_OK` 0, `SAWABONA_ERR_NULL_ARG` 1, `SAWABONA_ERR_UTF8` 2,
`SAWABONA_ERR_PROTOCOL` 3, `SAWABONA_ERR_COMPUTE` 4, `SAWABONA_PROOF_VERSION` 1.

### Library files

| Target | Shared library | Static library | Also |
|---|---|---|---|
| Linux | `lib/libsawabona_proof_ffi.so` (SONAME `libsawabona_proof_ffi.so`) | `lib/libsawabona_proof_ffi.a` | |
| macOS | `lib/libsawabona_proof_ffi.dylib` (install name `@rpath/libsawabona_proof_ffi.dylib`, ad-hoc signed) | `lib/libsawabona_proof_ffi.a` | |
| Windows MSVC | `lib/sawabona_proof_ffi.dll` | `lib/sawabona_proof_ffi.lib` | `lib/sawabona_proof_ffi.dll.lib`: the DLL's import library |
| Windows MinGW | `lib/sawabona_proof_ffi.dll` | `lib/libsawabona_proof_ffi.a` | `lib/libsawabona_proof_ffi.dll.a`: the DLL's import library |

On Windows MSVC mind the two `.lib` files: `sawabona_proof_ffi.lib` is the
**static** library, `sawabona_proof_ffi.dll.lib` the **import** library. On
MinGW, `libsawabona_proof_ffi.a` is the **static** library and
`libsawabona_proof_ffi.dll.a` the **import** library. The two Windows
archives are not interchangeable: use the MSVC one with `cl`/`link` (and
.NET, Java), the MinGW one with gcc or clang targeting MinGW (Go's cgo).

The base name every loader looks up is `sawabona_proof_ffi`: .NET
`[DllImport("sawabona_proof_ffi")]`, Java
`System.mapLibraryName("sawabona_proof_ffi")`, and `-lsawabona_proof_ffi` all
resolve to the files above.

Shared libraries are stripped of symbols (the exported functions stay) and
carry no debug info. The Linux, macOS and MinGW static libraries are stripped
of debug info (and, on Linux and MinGW, of the embedded LLVM bitcode only rustc
reads); the MSVC one is shipped as rustc writes it.

### Linking the static library

A static library does not carry its own dependencies: link these after it.
They are what `rustc --print native-static-libs` reports, and each archive
carries its own list in `lib/native-static-libs.txt` (one line, ready to paste
into a link command):

| Target | Extra link arguments |
|---|---|
| Linux (both) | `-lc -lm -lrt -lpthread -lgcc_s -lutil -lrt -lpthread -lm -ldl -lc` |
| macOS (both) | `-lc -lm -liconv -lSystem -lc -lm` (no frameworks) |
| Windows MSVC | `bcrypt.lib advapi32.lib kernel32.lib ntdll.lib userenv.lib ws2_32.lib dbghelp.lib synchronization.lib /defaultlib:msvcrt` |
| Windows MinGW | `-lbcrypt -ladvapi32 -lkernel32 -lntdll -luserenv -lws2_32 -ldbghelp -lsynchronization` |

The MSVC static library is built against the dynamic CRT: link with `/MD`.

The MinGW library is built by Rust's `x86_64-pc-windows-gnu` target with
mingw-w64 (msvcrt runtime). The DLL imports only Windows system DLLs, no
`libgcc_s`/`libwinpthread` DLL to ship. For a Go program the cgo directive is:

```
#cgo windows LDFLAGS: ${SRCDIR}/lib/libsawabona_proof_ffi.a -lbcrypt -ladvapi32 -lkernel32 -lntdll -luserenv -lws2_32 -ldbghelp -lsynchronization
```

With both libraries in one `lib/` directory, `-L<dir>/lib -lsawabona_proof_ffi`
picks the **shared** one (on MinGW, the import library). To link statically,
name the archive itself: `<dir>/lib/libsawabona_proof_ffi.a` followed by the
extra arguments above.

### Platform floors

| Target | Oldest system it loads on |
|---|---|
| Linux x86_64 / arm64 | glibc 2.28 (built in manylinux_2_28; the highest symbol version it needs is `GLIBC_2.28`): Debian 10+, Ubuntu 18.10+, RHEL/Alma/Rocky 8+, Fedora 29+, Amazon Linux 2023. Not musl (Alpine). |
| macOS x86_64 | macOS 10.12 |
| macOS arm64 | macOS 11.0 |
| Windows x86_64 (MSVC and MinGW) | Windows 10 (the Rust toolchain's own floor) |

The shared library on Linux needs `libc.so.6`, `libm.so.6`, `libpthread.so.0`,
`libgcc_s.so.1` and the dynamic loader, all part of any glibc system.

## How the SDKs consume it

Download the archive for the platform, check it against `SHA256SUMS`, extract
it, and point the SDK's existing variables at it instead of at an engine
checkout:

- **C, C++, Ada**: `FFI_LIBDIR=<dir>/lib`, header from `<dir>/include`. The
  Makefiles' `-L$(FFI_LIBDIR) -lsawabona_proof_ffi -Wl,-rpath,$(FFI_LIBDIR)`
  links the shared library as before.
- **Go (cgo)**: stage `<dir>/include/sawabona_proof.h` into `include/` and the
  library into `lib/`. For a self-contained binary, link the archive with its
  extra arguments (above) instead of `-lsawabona_proof_ffi`. On Windows use
  the **MinGW** archive.
- **Java (FFM)**: `-Dsawabona.ffi.lib=<dir>/lib/<shared library>`, or put the
  directory on the OS loader path.
- **C# (P/Invoke)**: ship the shared library as a native asset, e.g.
  `runtimes/<rid>/native/` with rid `linux-x64`, `linux-arm64`, `osx-x64`,
  `osx-arm64`, `win-x64` (the MSVC DLL).

## How it was built and checked

Built by `.github/workflows/ffi-release.yml` from the tagged commit with the
toolchain pinned in `rust-toolchain.toml` (Rust 1.100):
`cargo build --release --locked -p sawabona-proof-ffi --target <triple>`.
Linux targets build inside `quay.io/pypa/manylinux_2_28_*` on a runner of their
own architecture; macOS and Windows MSVC on their native runners; Windows MinGW
is cross-compiled on Linux with Ubuntu's mingw-w64.

On every target, a small C program (`sawabona-proof-ffi/smoke/smoke.c`) is
linked once against the static library and once against the shared library,
and must reproduce the known-answer vectors the Rust, Python and TypeScript
SDKs pin: SHA-256 of `abc`, and the golden GPV proof
`433b67c2c12e1d10ec6851de975731af7b5dd74e525c2428257b0a9ef9ddad9e` for the
fixed KAT inputs. The Linux smoke runs inside the glibc 2.28 container; the
MinGW archive is linked and run on a Windows runner with that runner's own
MinGW gcc, as a consumer would, and the release waits for it.

This release is not marked latest: the repository's latest release is the
engine's.

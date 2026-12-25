#!/usr/bin/env python3
"""Pack a staged sawabona-proof-ffi tree into its release archive(s).

    python3 .github/scripts/ffi-package.py <version> <target> [dist]

Reads <dist>/stage/<target> (written by ffi-build.sh) and writes
<dist>/out/sawabona-proof-ffi-<version>-<target>.tar.gz, plus a .zip of the
same tree for Windows targets. dist defaults to target/ffi-dist.

The archive is flat: include/, lib/, LICENSE and NOTICE sit at its root, so
`tar -xzf <archive> -C <dir>` gives <dir>/include and <dir>/lib. Entries are
sorted, owned by 0:0 and stamped with the commit time (SOURCE_DATE_EPOCH)
so the same tree packs to the same bytes.
"""

import gzip
import io
import os
import sys
import tarfile
import time
import zipfile
from pathlib import Path


def files_of(stage: Path):
    return sorted(p for p in stage.rglob("*") if p.is_file())


def mode_of(path: Path) -> int:
    # Shared libraries are executable mappings; the rest is data.
    return 0o755 if path.suffix in (".so", ".dylib", ".dll") else 0o644


def main() -> int:
    if len(sys.argv) not in (3, 4):
        print(__doc__, file=sys.stderr)
        return 2
    version, target = sys.argv[1], sys.argv[2]
    dist = Path(sys.argv[3] if len(sys.argv) == 4 else "target/ffi-dist")
    stage = dist / "stage" / target
    if not (stage / "include" / "sawabona_proof.h").is_file():
        print(f"{stage} is not a staged tree (no include/sawabona_proof.h)", file=sys.stderr)
        return 1
    out = dist / "out"
    out.mkdir(parents=True, exist_ok=True)
    mtime = int(os.environ.get("SOURCE_DATE_EPOCH", "0"))
    base = f"sawabona-proof-ffi-{version}-{target}"
    files = files_of(stage)

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        dirs = sorted({p.parent for p in files if p.parent != stage})
        for d in dirs:
            info = tarfile.TarInfo(d.relative_to(stage).as_posix())
            info.type, info.mode, info.mtime = tarfile.DIRTYPE, 0o755, mtime
            tar.addfile(info)
        for f in files:
            info = tarfile.TarInfo(f.relative_to(stage).as_posix())
            info.size, info.mode, info.mtime = f.stat().st_size, mode_of(f), mtime
            with f.open("rb") as fh:
                tar.addfile(info, fh)
    tgz = out / f"{base}.tar.gz"
    with open(tgz, "wb") as raw, gzip.GzipFile(
        filename="", mode="wb", fileobj=raw, mtime=mtime, compresslevel=9
    ) as gz:
        gz.write(buf.getvalue())
    written = [tgz]

    if "windows" in target:
        zpath = out / f"{base}.zip"
        stamp = max(mtime, 315532800)  # zip cannot express dates before 1980
        dt = time.gmtime(stamp)[:6]
        with zipfile.ZipFile(zpath, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for f in files:
                info = zipfile.ZipInfo(f.relative_to(stage).as_posix(), date_time=dt)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = mode_of(f) << 16
                zf.writestr(info, f.read_bytes())
        written.append(zpath)

    for w in written:
        print(f"{w} ({w.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

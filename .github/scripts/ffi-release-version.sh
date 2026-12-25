#!/usr/bin/env bash
# Pure preflight for ffi-release.yml: no build, no publication, no network.
#
# The native archives carry sawabona-proof-ffi's own version (the crate is
# Apache-2.0 and versioned apart from the engine), so a run started from a tag
# must name exactly that version: `sawabona-proof-ffi-v<version>`. A tag that
# does not match would publish archives whose names lie about their contents.
#
# The tag deliberately does NOT start with `v`: release.yml fires on `v*` and
# docker.yml on `v*.*.*`, and either would release the engine.
set -euo pipefail
crate=sawabona-proof-ffi
version=$(cargo metadata --no-deps --format-version 1 --locked \
  | python3 -c '
import json, sys
name = sys.argv[1]
print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"] == name))
' "$crate")
echo "$crate $version"
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$ ]]; then
  echo "not a version: $version" >&2
  exit 1
fi
if [[ "${GITHUB_REF:-}" == refs/tags/* && "${GITHUB_REF}" != "refs/tags/$crate-v$version" ]]; then
  echo "tag ${GITHUB_REF} does not match $crate's version $version (expected refs/tags/$crate-v$version)" >&2
  exit 1
fi
notes="$crate/RELEASE-NOTES-$version.md"
if [[ ! -s "$notes" ]]; then
  echo "$notes is missing or empty: the release body comes from it" >&2
  exit 1
fi
echo "version=$version" >> "${GITHUB_OUTPUT:?GITHUB_OUTPUT must name the step output file}"

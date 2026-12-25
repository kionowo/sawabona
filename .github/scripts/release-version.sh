#!/usr/bin/env bash
# Pure preflight: no publication and no network request.
#
# The crates that go to crates.io must carry one version between them, and a
# run started from a tag must be that version. sawabona-proof declares its own
# version (it is Apache-2.0 and stands alone), so the workspace version alone
# is not enough to check. It is the only crate published: sawabona-core says
# `publish = false`.
set -euo pipefail
crates=(sawabona-proof)
versions=$(cargo metadata --no-deps --format-version 1 --locked \
  | python3 -c '
import json, sys
want = sys.argv[1:]
pkgs = {p["name"]: p["version"] for p in json.load(sys.stdin)["packages"]}
for name in want:
    print(name, pkgs[name])
' "${crates[@]}")
echo "$versions"
version=$(echo "$versions" | awk '{print $2}' | sort -u)
if [[ $(echo "$version" | wc -l) -ne 1 ]]; then
  echo "the published crates disagree on their version" >&2
  exit 1
fi
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$ ]]; then
  echo "not a version: $version" >&2
  exit 1
fi
if [[ "${GITHUB_REF:-}" == refs/tags/* && "${GITHUB_REF}" != "refs/tags/v$version" ]]; then
  echo "tag ${GITHUB_REF} does not match the crates' version $version" >&2
  exit 1
fi
echo "version=$version" >> "${GITHUB_ENV:?GITHUB_ENV must name the step output file}"

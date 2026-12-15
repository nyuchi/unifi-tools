#!/usr/bin/env bash
# Writes the release version into the workspace from a tag (vX.Y.Z), so the binaries report it.
# Releases are tagged automatically from main (the org's auto-release), and the tag is the version:
# nothing in the repository is edited to release. Run it before any cargo command in the release.
set -euo pipefail
tag="${1:?usage: stamp-version.sh vX.Y.Z}"
case "$tag" in v[0-9]*.[0-9]*.[0-9]*) ;; *) echo "not a version tag: $tag" >&2; exit 1 ;; esac
version="${tag#v}"
sed -i.bak '/^\[workspace.package\]/,/^\[/ s/^version = ".*"$/version = "'"$version"'"/' Cargo.toml
rm -f Cargo.toml.bak
# the internal path dependencies name the same version (cargo deny refuses an unpinned path dependency)
for f in Cargo.toml crates/*/Cargo.toml; do
  sed -i.bak -E 's|(path = "[^"]+", version = ")[^"]+(")|\1'"$version"'\2|' "$f"
  rm -f "$f.bak"
done
grep -q "^version = \"$version\"$" Cargo.toml || { echo "could not stamp $version into Cargo.toml" >&2; exit 1; }
cargo update --workspace --quiet   # only the workspace members' own lines in Cargo.lock change
echo "stamped $version"

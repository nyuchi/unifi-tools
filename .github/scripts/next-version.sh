#!/usr/bin/env bash
# Prints the next release tag (vX.Y.Z) after the highest vX.Y.Z tag in this clone.
#   usage: next-version.sh patch|minor|major
# A merge titled fix:, chore:, docs: or ci: is a patch and feat: is a minor (main-release.yml
# chooses); a major is only ever chosen by a person running the workflow by hand.
set -euo pipefail
bump="${1:?usage: next-version.sh patch|minor|major}"
latest="$(git tag --list 'v[0-9]*.[0-9]*.[0-9]*' | sed 's/^v//' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+$' | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1 || true)"
latest="${latest:-0.0.0}"
IFS=. read -r major minor patch <<<"$latest"
case "$bump" in
  major) major=$((major + 1)); minor=0; patch=0 ;;
  minor) minor=$((minor + 1)); patch=0 ;;
  patch) patch=$((patch + 1)) ;;
  *) echo "bump must be patch, minor or major, not '$bump'" >&2; exit 1 ;;
esac
[ "$major" -le 999 ] || { echo "major would pass 999" >&2; exit 1; }
echo "v$major.$minor.$patch"

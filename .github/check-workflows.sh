#!/bin/sh
# Workflow policy, run by CI (the `pins` job) and by `crates/unifi-ops/tests/workflows.rs`.
#   1. every `uses:` is pinned to a full 40-hex commit SHA;
#   2. the word pull_request_target appears nowhere outside a full-line comment,
#      whatever the YAML form (block key, flow list, flow map, scalar, quoted).
# Usage: check-workflows.sh DIR   (checks DIR/*.yml). Exit 1 on any finding.
set -eu
dir="${1:?usage: check-workflows.sh DIR}"
status=0
for f in "$dir"/*.yml "$dir"/*.yaml; do
  [ -f "$f" ] || continue
  bad="$(grep -hE '^[[:space:]]*-?[[:space:]]*uses:' "$f" | grep -vE '@[0-9a-f]{40}([[:space:]]|$)' || true)"
  if [ -n "$bad" ]; then echo "unpinned actions in $f:"; echo "$bad"; status=1; fi
  if grep -vE '^[[:space:]]*#' "$f" | grep -qw 'pull_request_target'; then
    echo "pull_request_target is not allowed ($f)"; status=1
  fi
done
exit "$status"

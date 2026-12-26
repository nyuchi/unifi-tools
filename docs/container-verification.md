# Container verification record

Checked on 2026-12-07.

| What                                                                                                                                                                                                                                                                                                          | Result                                            |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------- |
| `Containerfile` builds for `linux/amd64` (CI job `container`, buildx)                                                                                                                                                                                                                                         | pass                                              |
| `Containerfile` builds for `linux/arm64` (CI job `container-arm64`, native arm runner)                                                                                                                                                                                                                        | pass                                              |
| Static musl binaries start (`--version`) (CI job `musl`)                                                                                                                                                                                                                                                      | pass                                              |
| Image built locally with Apple `container` 1.7.1 (arm64, release profile with LTO off for speed; the Containerfile's own LTO build stalled the 2 GB shared builder)                                                                                                                                           | pass                                              |
| All four binaries start in the image (`--version`)                                                                                                                                                                                                                                                            | pass                                              |
| `container run --read-only` with secrets mounted as a folder; `unifi-ops healthcheck` inside the container                                                                                                                                                                                                    | pass                                              |
| No token gives 401; `/about` answers                                                                                                                                                                                                                                                                          | pass                                              |
| Inspector CLI through the container: `tools/list` shows the tools; `unifi_api_status` says `Could not reach UniFi (network error).` (upstream pointed at an unreachable loopback address, no UniFi was contacted); a read token calling `unifi_restart_device` is refused with the missing-permission message | pass                                              |
| Compose file run with `docker compose` or `podman compose`                                                                                                                                                                                                                                                    | **not done** (no Docker or Podman on the machine) |

## Notes

- The local image was built with `CARGO_PROFILE_RELEASE_LTO=false` and 16 codegen units, because the release profile (fat LTO, one codegen unit) stalled the existing 2 GB builder VM. CI builds the real profile on amd64 and arm64.
- The Inspector run used a throwaway key and token and an `http://127.0.0.1:1` upstream, so no UniFi service was contacted. Tool calls against the fake UniFi are covered by `crates/unifi-mcp/tests/e2e.rs`.
- `container run --mount type=bind` takes a directory, not a single file; the earlier recipe in this repository was wrong on that and is fixed.

## Verify a release image

Every release image is signed keyless by `main-release.yml` on `main`. Pin the signer to that file
and branch, so an image built from any other branch or workflow is refused:

```sh
cosign verify ghcr.io/nyuchi/unifi-tools:vX.Y.Z \
  --certificate-identity "https://github.com/nyuchi/unifi-tools/.github/workflows/main-release.yml@refs/heads/main" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com"
```

The release itself is created and published only from `main`: a manual run of the workflow on
another branch stops before it does anything.

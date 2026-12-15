# Publishing checklist

Nothing here has been done for you: the repository is private and nothing is published.

- [ ] **Secret scan clean**: `cargo test -p unifi-ops --test scan` (tree) and a history scan (`git log -p --all | grep -iE 'key|token|secret'` or gitleaks) with no findings.
- [ ] **History review**: the base history of this repository (before the Rust workspace) contains the original owner-specific runbooks, addresses and host names. The tree is clean; the history is not. Publish from a fresh repository seeded with a squashed tree, or rewrite history, rather than making this repository public as it is.
- [ ] **Licence**: Apache-2.0 `LICENSE`; `NOTICE` keeps the attribution for the code derived from the monitoring toolkit; `cargo deny check` passes (no openssl, no ring).
- [ ] **Branding**: README says "not affiliated with Ubiquiti"; no Ubiquiti logos or artwork; "UniFi" is used descriptively.
- [ ] **API terms**: read Ubiquiti's current Site Manager API terms and fair-use limits; the project is rate-limit friendly by design (90 requests per minute per console, caches), and says so.
- [ ] **Actions pinned**: pin the Docker, cosign and attestation actions in `.github/workflows` to full commit SHAs (they use version tags now).
- [ ] **Release path**: every push to `main` is a release, made by `main-release.yml` alone: next version from the tags (a `feat:` merge is a minor, anything else a patch, a major only by running the workflow by hand), binaries and image built and signed, then the release created as a draft, filled and published, in that order, because published releases are immutable. The version is stamped into the build (`.github/scripts/stamp-version.sh`). Enable immutable releases and tag protection in the repository settings.
- [ ] **Plugin**: `claude plugin validate .` passes (last output in [plugin-validate.txt](plugin-validate.txt)); add it to CI if the CLI is installable there.
- [ ] **Registry**: edit `server.json` (name, image tag) and publish it to the MCP Registry yourself.
- [ ] **Contact**: set a private security contact in `SECURITY.md`.

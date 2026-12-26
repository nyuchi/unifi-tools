<!--
  Thanks for contributing! Please make sure you've read CONTRIBUTING.md
  and AGENTS.md in this repo before opening this PR.

  Your PR title MUST follow Conventional Commits, e.g.:
    feat(ui): add dark-mode toggle to settings
    fix(auth): refresh token race condition
    docs: clarify SECURITY.md reporting steps
-->

## Summary

<!-- One or two sentences: what does this PR do and why? -->

## Linked issue(s)

<!-- Use "Closes #123" to auto-close an issue on merge. Use "Refs #123"
     for related-but-not-closing issues. Remove this section if N/A. -->

Closes #

## Type of change

<!-- Check all that apply. Must match your Conventional Commits type. -->

- [ ] `feat` — user-visible new feature
- [ ] `fix` — user-visible bug fix
- [ ] `perf` — performance improvement
- [ ] `refactor` — code change, no behaviour change
- [ ] `docs` — documentation only
- [ ] `test` — tests only
- [ ] `build` — build system, packaging, dependencies
- [ ] `ci` — CI configuration
- [ ] `chore` — maintenance
- [ ] `revert` — revert of a prior commit

## Breaking change?

- [ ] This PR introduces a breaking change.

<!-- If yes: describe what breaks, who is affected, and the migration
     path. Include the `BREAKING CHANGE:` footer in at least one commit. -->

## How has this been tested?

<!-- Describe the tests you ran. For UI changes, include screenshots or
     screen recordings of the golden path and any relevant edge cases. -->

## Checklist

<!-- All boxes must be ticked before a maintainer will merge. These mirror
     the requirements in CONTRIBUTING.md and AGENTS.md — they are not
     suggestions. -->

### Process

- [ ] My PR **title** follows [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/).
- [ ] All of my commits are **signed** and show "Verified" on GitHub
      (GPG or SSH).
- [ ] All of my commits have a **DCO sign-off** (`Signed-off-by:` trailer,
      added by `git commit -s`).
- [ ] My branch name follows `<type>/<short-kebab-description>`.
- [ ] I have **rebased** onto the latest default branch; no merge commits
      from the base branch in this PR.
- [ ] I have added or updated **tests** covering the change (or explained
      below why tests aren't applicable).
- [ ] I have updated **documentation** (README, inline docs, changelog,
      migration notes) where relevant.
- [ ] I ran the repo's local checks (lint, typecheck, tests) and they pass.
- [ ] Any new **runtime dependencies** are justified in this PR description
      (name, version, license, why).
- [ ] If this is a breaking change, I have marked the box above and
      included a `BREAKING CHANGE:` footer in at least one commit.

### Merge blockers

<!-- Tick the boxes that are relevant to this PR. If none apply,
     check "N/A" and leave the others blank. -->

- [ ] **N/A** — this change does not touch code, dependencies, workflows
      or anything a UniFi console answers.
      _(If ticked, skip the remaining boxes in this section.)_
- [ ] **Nothing private** — no keys, tokens, private keys, real addresses,
      host names, device names or e-mail addresses appear anywhere in the
      diff or in this description. `cargo test -p unifi-ops --test scan` passes.
- [ ] **Writes stay gated** — anything that changes a UniFi console has a dry
      run, an explicit confirm, a permission tier and an audit line.
- [ ] **No live calls** — tests use fakes, never a real console.
- [ ] **Dependencies** — Rust only, no `openssl` or `ring`, and
      `cargo deny check` passes.
- [ ] **New GitHub Actions** are pinned to a 40-character commit SHA
      (not a floating tag).

## Screenshots / recordings

<!-- Optional. Drag-and-drop images or .mov/.mp4 files here. -->

## Additional notes

<!-- Optional. Anything reviewers should know before looking at the diff:
     deployment concerns, feature-flag state, follow-up PRs, etc. -->

# Publishing pasu-events

The only approved registry package is `pasu-events`. GHCR images use a separate
[images.yml](../.github/workflows/images.yml) workflow. The maintainer decides the version, main commit and tag
timing. Each version is permanent. Never use a workspace-wide publish.

## Trusted publisher for pasu-events

The [first version](https://crates.io/crates/pasu-events/0.3.0) is already
published. Skip manual publication. After the reviewed workflows reach main,
confirm that `release.yml` contains the registry job and configure the
[trusted publisher](https://crates.io/crates/pasu-events/settings/new-trusted-publisher).

| Field | Value |
| --- | --- |
| Provider | GitHub |
| Repository owner | `CharmingGroot` |
| Repository name | `pasu` |
| Workflow filename | `release.yml` |
| Environment name | `crates-io` |

Require trusted publishing for new versions. Remove obsolete entries for this
crate after verifying the new configuration. Keep `PASU_EVENTS_TRUSTED` unset
until the first tag for a **new** crate version.

## Bootstrap for a future approved crate

Review the [proposed package order and release gates](crate-rollout.md).
Planning a package does not add it to the publisher allowlist.

1. Review the package allowlist, tag policy and release workflow before
   adding any crate. Keep automatic publication disabled for the initial tag.
2. Inspect the package contents, run the tests on stable and the declared MSRV,
   and verify the release commit. Follow the [Cargo publishing guide](https://doc.rust-lang.org/cargo/reference/publishing.html)
   for the first manual publication. Revoke the short-lived token immediately.
3. Confirm ownership, version and a fresh consumer build. Configure the
   publisher for the new crate and require trusted publishing for updates.

## Later releases

- Check tag protection, the environment reviewer and its tag-only deployment
  policy. Keep the switch off for image-only releases.
- After CI passes, compare the approved main commit, changelog, package
  version and stable tag. Push an annotated tag only with explicit approval.
- Check the workflow commit before approving the deployment in Actions.
  Verify the public archive, documentation and consumer build after publication.
- A failed publication requires checking registry state before retry. Never
  move a published tag or attempt to overwrite a released version.

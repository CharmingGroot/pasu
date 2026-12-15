# Publishing pasu-events

The only approved registry package is `pasu-events`. Keep the GHCR image
workflow separate. The maintainer decides the version, main commit and tag
timing. Each version is permanent. Never use a workspace-wide publish.

## Bootstrap once

1. Keep the Actions repository variable `PASU_EVENTS_TRUSTED` unset. Merge
   the reviewed package and [crates.yml](../.github/workflows/crates.yml)
   through the release branch. Check CI and the exact main commit in a clean
   release checkout. Inspect `cargo package -p pasu-events --locked --list`,
   then run `cargo package -p pasu-events --locked`. Verify the extracted
   package and test the declared MSRV.
2. Verify the maintainer email on crates.io. Generate a short-lived token for
   publishing a new crate, scoped to `pasu-events`. Keep it out of chat,
   logs, GitHub secrets and source files. The maintainer runs `cargo login`
   locally, followed by `cargo publish --locked --registry crates-io -p pasu-events`.
   Run `cargo logout` and revoke the token even if publication fails.
3. Verify the registry version and build a fresh consumer. In the crate
   settings add a GitHub Trusted Publisher for owner `CharmingGroot`, repo
   `pasu`, workflow `crates.yml`, environment `crates-io`. Require trusted
   publishing for all new versions. Verify the setting and ownership.
4. Leave the switch off for the entire initial release, including the image
   tag. Enable `PASU_EVENTS_TRUSTED=true` only for subsequent releases.
   Never retrigger the bootstrap tag.

## Later releases

- Check tag protection, the environment reviewer and its tag-only deployment
  policy. Keep the switch off for image-only releases.
- After CI passes, compare the approved main commit, changelog, package
  version and stable tag. Push an annotated tag only with explicit approval.
- Check the workflow commit before approving the deployment in Actions.
  Verify the public archive, documentation and consumer build after publication.
- A failed publication requires checking registry state before retry. Never
  move a published tag or attempt to overwrite a released version.

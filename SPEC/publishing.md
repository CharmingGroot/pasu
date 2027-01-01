# Publishing to crates.io

Nine portable packages share the workspace version and one release tag. The
list is `PACKAGES` in [registry.py](registry.py). GHCR images use a separate
[images.yml](../.github/workflows/images.yml) workflow that listens to the same
tags, and [app.yml](../.github/workflows/app.yml) builds the installer of the
desktop app. The maintainer decides the version, main commit and tag timing.
Each version is permanent.

| Order | Packages |
| --- | --- |
| 1 | `pasu-core`, `pasu-events` |
| 2 | `pasu-journal`, `pasu-pii-kr` |
| 3 | `pasu-rules`, `pasu-audit`, `pasu-ui`, `pasu-inspect-presidio` |
| 4 | `pasu-proxy` |

Cargo works out this order when it publishes them together. A package is
released even when it has not changed, so that one version always names one set
of packages that were tested together.

## First version of a package

crates.io accepts a trusted publisher only for a package that already exists.
The maintainer publishes the first version by hand.

1. Merge the release branch into `main` and wait for CI. Create a clean checkout
   of that commit. Keep `CRATES_IO_TRUSTED` unset.
2. Run the check for every package, then a dry run of the whole set.

   ```bash
   packaging/check-crate.sh pasu-core
   cargo publish --dry-run --locked --registry crates-io -p pasu-core -p pasu-rules
   ```

3. Create a token with the `publish-new` scope, the `pasu-*` pattern and the
   shortest expiry. Enter it with `cargo login` in a terminal. Never paste it
   into an issue, a chat or a log.
4. Publish with Cargo 1.90 or later. crates.io accepts five new packages at once
   and one more every ten minutes after that, so publish at most five and wait
   before the rest. Name a package only after its dependencies.
5. Run `cargo logout` and revoke the token.
6. Check the owner, checksum, documentation page and a build in a new project.

## Trusted publisher

Configure each package at
`https://crates.io/crates/<package>/settings/new-trusted-publisher`.

| Field | Value |
| --- | --- |
| Provider | GitHub |
| Repository owner | `CharmingGroot` |
| Repository name | `pasu` |
| Workflow filename | `release.yml` |
| Environment name | `crates-io` |

Require trusted publishing for new versions. After all nine packages are
configured, set the repository variable `CRATES_IO_TRUSTED` to `true`.

## Later releases

1. Raise `version` in the workspace manifest together with the versions of the
   pasu packages under `[workspace.dependencies]`, and the one in
   `app/Cargo.toml`. Cut the changelog section.
2. Merge the release branch into `main` and wait for CI.
3. Push an annotated `vX.Y.Z` tag on that commit with explicit approval. The
   workflow requires a commit on `main` and the same version in all nine
   packages.
4. Compare the workflow commit with the approved one, then approve the
   `crates-io` deployment in Actions.
5. Verify the public archives, documentation and a build in a new project.
6. The tag also leaves a draft release with the macOS installer and its
   checksum. Install it on a Mac, write the notes and publish the draft. The
   apps that people have tell of the version from then on.

If publishing stops halfway, read the error, then rerun the failed job. It asks
the registry which packages still lack the version and publishes only those. Fix
a defect in a published package with a new version. Never move a published tag.

## Add a package

Add the manifest metadata, README, LICENSE and an `include` list. Add the package
to `PACKAGES` and to the `package` job in
[ci.yml](../.github/workflows/ci.yml). [test_registry.py](test_registry.py)
fails if a publishable portable package is missing from the list or if a
published package depends on one that is not. Publish its first version by hand
before the next tag.

#!/usr/bin/env bash
# Verify what a crate would publish. Never uploads anything.
# Usage: packaging/check-crate.sh <crate> [cargo test arguments...]
# Checks the file list, then tests the unpacked archive outside the workspace.
set -euo pipefail

crate=$1
shift
cd "$(dirname "$0")/.."

# A file the include list must leave out. cargo would pack it otherwise,
# because an untracked file that Git does not ignore belongs to the package.
probes=("crates/$crate/AGENTS.local.md")
if [[ -d "crates/$crate/rules/user" ]]; then
  probes+=("crates/$crate/rules/user/private.yaml")
fi
work=$(mktemp -d)
created=()
cleanup() {
  rm -rf "$work"
  if ((${#created[@]})); then rm -f "${created[@]}"; fi
}
trap cleanup EXIT
for probe in "${probes[@]}"; do
  if [[ -e $probe ]]; then
    echo "error: $probe already exists" >&2
    exit 1
  fi
  created+=("$probe")
  echo "must not be published" >"$probe"
done

files=$(cargo package --locked --allow-dirty --list -p "$crate")
for required in LICENSE README.md Cargo.toml; do
  if ! grep -qx "$required" <<<"$files"; then
    echo "error: $crate does not package $required" >&2
    exit 1
  fi
done
if unwanted=$(grep -E '(^|/)(AGENTS|CLAUDE)[^/]*\.md$|^worklog|(^|/)\.env|^rules/user/.*\.ya?ml$' <<<"$files"); then
  printf 'error: %s packages local files:\n%s\n' "$crate" "$unwanted" >&2
  exit 1
fi
cmp LICENSE "crates/$crate/LICENSE"
rm -f "${created[@]}"
created=()

cargo package --locked --allow-dirty -p "$crate"
target=$(cargo metadata --locked --no-deps --format-version 1 |
  python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')
version=$(cargo metadata --locked --no-deps --format-version 1 |
  python3 -c 'import json, sys; print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"] == sys.argv[1]))' "$crate")
tar -xzf "$target/package/$crate-$version.crate" -C "$work"
CARGO_TARGET_DIR="$work/target" cargo test --locked \
  --manifest-path "$work/$crate-$version/Cargo.toml" "$@"
echo "$crate $version: package verified"

#!/usr/bin/env bash
# Verify what a crate would publish. Never uploads anything.
# Usage: packaging/check-crate.sh <crate> [cargo test arguments...]
# Checks the file list, then tests the unpacked archive outside the workspace.
# The pasu crates it depends on are packaged and unpacked with it, so the check
# works before any of them is in the registry. Needs cargo 1.90 or later to
# package. Set TEST_TOOLCHAIN to run the tests on another one, e.g. 1.86.0.
set -euo pipefail

crate=$1
shift
cd "$(dirname "$0")/.."

# The crate first, then every pasu crate it needs, including optional and dev.
list=$(cargo metadata --locked --no-deps --format-version 1 | python3 -c '
import json, sys
packages = {p["name"]: p for p in json.load(sys.stdin)["packages"]}
queue = [sys.argv[1]]
for name in queue:
    for dep in packages[name]["dependencies"]:
        if dep["name"] in packages and dep["name"] not in queue:
            queue.append(dep["name"])
for name in queue:
    print(name, packages[name]["version"])
' "$crate")
target=$(cargo metadata --locked --no-deps --format-version 1 |
  python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')

# A file the include list must leave out. cargo would pack it otherwise,
# because an untracked file that Git does not ignore belongs to the package.
probes=("crates/$crate/AGENTS.local.md")
if [[ -d "crates/$crate/rules/user" ]]; then
  probes+=("crates/$crate/rules/user/private.yaml")
fi
work=$(mktemp -d)
created=()
cleanup() {
  rm -rf "${work:?}"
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

packages=()
patches=()
while read -r name version; do
  packages+=(-p "$name")
  if [[ $name != "$crate" ]]; then
    patches+=(--config "patch.crates-io.$name.path=\"$work/$name-$version\"")
  fi
done <<<"$list"
# The tests below compile the unpacked archive, so skip cargo's own build.
cargo package --locked --allow-dirty --no-verify "${packages[@]}"
while read -r name version; do
  tar -xzf "$target/package/$name-$version.crate" -C "$work"
done <<<"$list"

# A patched dependency changes its lockfile entry. Only a crate without pasu
# dependencies can keep --locked.
test=(cargo)
if [[ -n ${TEST_TOOLCHAIN:-} ]]; then test+=("+$TEST_TOOLCHAIN"); fi
test+=(test --manifest-path "$work/$crate-$(head -1 <<<"$list" | cut -d' ' -f2)/Cargo.toml")
if ((${#patches[@]})); then test+=("${patches[@]}"); else test+=(--locked); fi
CARGO_TARGET_DIR="$work/target" "${test[@]}" "$@"
echo "$crate: package verified"

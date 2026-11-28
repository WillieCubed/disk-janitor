#!/usr/bin/env bats
# install -> uninstall round-trip in a throwaway HOME. No scheduler activation,
# no touching the real machine.

setup() {
  REPO="$(cd "$BATS_TEST_DIRNAME/.." && pwd)"
  SB="$(mktemp -d)"
  mkdir -p "$SB/.codex"
  printf 'existing codex guidance\n' > "$SB/.codex/AGENTS.md"
  printf 'prefer-frozen-lockfile=true\n' > "$SB/.npmrc"   # pre-existing, must be restored
  mkdir -p "$SB/.config/pnpm"
  printf 'packageImportMethod: copy\nsaveExact: true\n' > "$SB/.config/pnpm/config.yaml"
}

# Published runtime releases are read-only; make the sandbox writable before removing it.
teardown() { chmod -R u+w "$SB"; rm -rf "$SB"; }

dj() {
  env -i HOME="$SB" XDG_CONFIG_HOME="$SB/.config" PATH="$PATH" DISK_JANITOR_HOME="$SB/.dj" \
      DISK_JANITOR_NO_SCHED=1 DISK_JANITOR_STORAGE_ROOT="${STORAGE_ROOT:-none}" TERM=dumb bash "$REPO/bin/disk-janitor" "$@"
}

@test "version prints" {
  run dj version
  [ "$status" -eq 0 ]
  [[ "$output" == *"disk-janitor v"* ]]
}

@test "install configures dedup, symlink, and scheduler state" {
  run dj install --with-agent-guidance
  [ "$status" -eq 0 ]
  grep -q 'managed-by: disk-janitor' "$SB/.cargo/config.toml"
  grep -q 'package-import-method=' "$SB/.npmrc"
  [ -f "$SB/.dj/state/backups/npmrc" ]              # original npmrc backed up
  grep -q 'disk-janitor:worktrees' "$SB/.codex/AGENTS.md"
  [ -L "$SB/.local/bin/disk-janitor" ]
  [ -f "$SB/.dj/state/scheduler" ]
}

@test "uninstall reverts everything cleanly" {
  dj install --with-agent-guidance
  run dj uninstall
  [ "$status" -eq 0 ]
  [ ! -e "$SB/.cargo/config.toml" ]                 # we created it -> removed
  grep -q 'prefer-frozen-lockfile=true' "$SB/.npmrc" # original restored
  ! grep -q 'disk-janitor:worktrees' "$SB/.codex/AGENTS.md"
  grep -q 'existing codex guidance' "$SB/.codex/AGENTS.md"
  [ ! -e "$SB/.local/bin/disk-janitor" ]
  [ ! -e "$SB/.dj/state/scheduler" ]
}

@test "pnpm 11+ config.yaml gets the same settings as ~/.npmrc" {
  mkdir -p "$SB/ext"
  STORAGE_ROOT="$SB/ext" dj install
  STORAGE_ROOT="$SB/ext" dj install                  # a reinstall must not stack a second block
  yaml="$SB/.config/pnpm/config.yaml"
  [ "$(grep -c 'managed-by: disk-janitor begin' "$yaml")" -eq 1 ]
  [ "$(grep -c '^packageImportMethod:' "$yaml")" -eq 1 ]  # pnpm rejects duplicate keys
  grep -q "^storeDir: \"$SB/ext/caches/pnpm-store\"" "$yaml"
  grep -q '^saveExact: true' "$yaml"
}

@test "uninstall restores the user's own pnpm config.yaml values" {
  dj install
  run dj uninstall
  [ "$status" -eq 0 ]
  yaml="$SB/.config/pnpm/config.yaml"
  ! grep -q 'managed-by' "$yaml"
  grep -q '^packageImportMethod: copy' "$yaml"
  grep -q '^saveExact: true' "$yaml"
}

@test "uninstall deletes a pnpm config.yaml it created" {
  rm "$SB/.config/pnpm/config.yaml"
  dj install
  [ -f "$SB/.config/pnpm/config.yaml" ]
  dj uninstall
  [ ! -e "$SB/.config/pnpm/config.yaml" ]
}

@test "run --dry-run deletes nothing" {
  mkdir -p "$SB/Projects/demo"
  run dj run --dry-run
  [ "$status" -eq 0 ]
  [[ "$output" == *"[dry-run]"* ]]
}

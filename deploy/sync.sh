#!/bin/sh
# Pull config from git, validate, reload; roll back to the previous commit on failure.
# Runs from warren-sync.timer on every node so both converge on the same commit.
# Config is a directory of *.jsonc / *.json files (see deploy/README.md).
set -eu
REPO="${WARREN_CONFIG_REPO:-/etc/warren}"
CONFIG="${WARREN_CONFIG:-$REPO}"
WARREN="${WARREN_BIN:-/usr/local/bin/warren}"
BRANCH="${WARREN_BRANCH:-main}"
LOCK="${WARREN_SYNC_LOCK:-/tmp/warren-sync.lock}"

log() { echo "warren-sync: $*"; logger -t warren-sync "$*" 2>/dev/null || true; }

# Serialize concurrent timer/manual runs.
if command -v flock >/dev/null 2>&1; then
  exec 9>"$LOCK"
  if ! flock -n 9; then
    log "another sync is already running, skipping"
    exit 0
  fi
fi

cd "$REPO"
old="$(git rev-parse HEAD)"
git fetch --quiet origin "$BRANCH"
new="$(git rev-parse "origin/$BRANCH")"
if [ "$old" = "$new" ]; then
  exit 0
fi

log "updating $old -> $new"
git merge --ff-only --quiet "origin/$BRANCH" || { log "non fast-forward, refusing"; exit 1; }

rollback() {
  log "$1, rolling back to $old"
  git reset --hard --quiet "$old"
  "$WARREN" -c "$CONFIG" reload >/dev/null 2>&1 || true
  exit 1
}

"$WARREN" -c "$CONFIG" validate || rollback "validate failed for $new"
"$WARREN" -c "$CONFIG" reload || rollback "reload failed for $new"
log "now at $new"
# Keep the editor schema in step with the running binary (best effort), but
# never overwrite a git-tracked schema file (that would break future ff-only merges).
SCHEMA_OUT="$CONFIG/warren.schema.json"
if ! git -C "$REPO" ls-files --error-unmatch -- "$SCHEMA_OUT" >/dev/null 2>&1; then
  "$WARREN" schema -o "$SCHEMA_OUT" >/dev/null 2>&1 || true
fi

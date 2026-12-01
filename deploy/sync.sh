#!/bin/sh
# Pull config from git, validate, reload; roll back to the previous commit on failure.
# Runs from warren-sync.timer on every node so both converge on the same commit.
# Config is a directory of *.jsonc / *.json files (see deploy/README.md).
set -eu
REPO="${WARREN_CONFIG_REPO:-/etc/warren}"
CONFIG="${WARREN_CONFIG:-$REPO}"
WARREN="${WARREN_BIN:-/usr/local/bin/warren}"
BRANCH="${WARREN_BRANCH:-main}"

log() { echo "warren-sync: $*"; logger -t warren-sync "$*" 2>/dev/null || true; }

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
# Keep the editor schema in the repo in step with the running binary (best effort).
"$WARREN" schema -o "$CONFIG/warren.schema.json" >/dev/null 2>&1 || true

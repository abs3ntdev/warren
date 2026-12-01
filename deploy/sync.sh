#!/bin/sh
# Pull config from git, validate, reload; roll back to the previous commit on failure.
# Runs from splitdns-sync.timer on every node so both converge on the same commit.
# Config is a directory of *.jsonc / *.json files (see deploy/README.md).
set -eu
REPO="${SPLITDNS_CONFIG_REPO:-/etc/splitdns}"
CONFIG="${SPLITDNS_CONFIG:-$REPO}"
SPLITDNS="${SPLITDNS_BIN:-/usr/local/bin/splitdns}"
BRANCH="${SPLITDNS_BRANCH:-main}"

log() { echo "splitdns-sync: $*"; logger -t splitdns-sync "$*" 2>/dev/null || true; }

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
  "$SPLITDNS" -c "$CONFIG" reload >/dev/null 2>&1 || true
  exit 1
}

"$SPLITDNS" -c "$CONFIG" validate || rollback "validate failed for $new"
"$SPLITDNS" -c "$CONFIG" reload || rollback "reload failed for $new"
log "now at $new"
# Keep the editor schema in the repo in step with the running binary (best effort).
"$SPLITDNS" schema -o "$CONFIG/splitdns.schema.json" >/dev/null 2>&1 || true

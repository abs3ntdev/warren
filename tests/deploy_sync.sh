#!/bin/sh
# Run from the project root. Only the disposable fixture has a Git remote (itself).
set -eu
script=$PWD/deploy/sync.sh
root=$(mktemp -d "$PWD/target/sync-test.XXXXXX")
trap 'rm -rf "$root"' EXIT
export WARREN_CONFIG_REPO="$root" WARREN_BIN="$root/warren" WARREN_SYNC_LOCK="$root/lock" WARREN_BRANCH=main
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_ALLOW_PROTOCOL=file
cd "$root"
git init -q -b deployed
git fast-import --quiet <<'EOF'
commit refs/heads/deployed
committer Fixture <test@example.invalid> 1000000000 +0000
data 3
old
M 100644 inline config.json
data 3
{}
M 100644 inline other
data 4
old

commit refs/heads/main
committer Fixture <test@example.invalid> 1000000001 +0000
data 3
new
from refs/heads/deployed
M 100644 inline config.json
data 5
{  }

EOF
git read-tree -u --reset HEAD
git remote add origin .
cat > warren <<'EOF'
#!/bin/sh
echo "$3" >> calls
if [ "$3" = validate ]; then
  if [ -f concurrent ]; then
    echo edit > config.json
    git add config.json
  fi
  exit 1
fi
EOF
chmod +x warren
old=$(git rev-parse HEAD)
for mode in unstaged staged; do
  echo edit > other
  if [ "$mode" = staged ]; then git add other; fi
  if sh "$script"; then exit 1; fi
  test "$(git rev-parse HEAD)" = "$old"
  test "$(head -1 other)" = edit
  test ! -e calls
  if [ "$mode" = staged ]; then test "$(git show :other)" = edit; fi
  git restore --staged --worktree other
done
if sh "$script"; then exit 1; fi
test "$(git rev-parse HEAD)" = "$old"
test "$(tail -1 calls)" = reload
: > concurrent
if sh "$script"; then exit 1; fi
test "$(git rev-parse HEAD)" = "$(git rev-parse main)"
test "$(git show :config.json)" = edit
test "$(head -1 config.json)" = edit
test "$(tail -1 calls)" = validate

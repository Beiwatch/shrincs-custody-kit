#!/bin/sh
# Fetch the reference SHRINCS / P2MR test framework that setup.py, fund.py and restore_pair.py import:
# shrincsnet/bitcoin-dev at commit b3f02cbb89d73cabfd69ca3e81c2c145d735eb79, shallow and
# sparse (test/functional/test_framework, plus COPYING), into ./vendor/bitcoin-dev (this folder).
# Read-only fetch from GitHub; no credentials needed. ./vendor is gitignored.
set -eu
cd "$(dirname "$0")"
REPO=https://github.com/shrincsnet/bitcoin-dev
COMMIT=b3f02cbb89d73cabfd69ca3e81c2c145d735eb79
DEST=vendor/bitcoin-dev

if [ -d "$DEST/.git" ]; then
  have=$(git -C "$DEST" rev-parse HEAD 2>/dev/null || true)
  if [ "$have" = "$COMMIT" ]; then echo "vendor already at $COMMIT"; exit 0; fi
  echo "$DEST exists at '$have', expected $COMMIT; remove it and rerun" >&2; exit 1
fi
mkdir -p "$DEST"
git -C "$DEST" init -q
git -C "$DEST" remote add origin "$REPO"
git -C "$DEST" sparse-checkout set --no-cone /test/functional/test_framework/ /COPYING
git -C "$DEST" fetch -q --depth 1 --filter=blob:none origin "$COMMIT"
git -C "$DEST" checkout -q --detach FETCH_HEAD
test "$(git -C "$DEST" rev-parse HEAD)" = "$COMMIT"
echo "vendor ready: $DEST at $COMMIT"

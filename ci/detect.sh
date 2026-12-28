#!/usr/bin/env bash
# Thin-shell helper: decide build/admin from changed trigger files.
# Env in: EVENT, BEFORE, RUN_ADMIN. Writes build=/admin= to
# $GITHUB_OUTPUT (or stdout when run locally / in mock tests).
set -euo pipefail
GITHUB_OUTPUT="${GITHUB_OUTPUT:-/dev/stdout}"
build=false; admin=false
if [ "$EVENT" = "workflow_dispatch" ]; then
  build=true
  if [ "$RUN_ADMIN" = "true" ]; then admin=true; fi
else
  changed=""
  if [ -n "${BEFORE:-}" ] && git cat-file -e "$BEFORE^{commit}" 2>/dev/null; then
    changed="$(git diff --name-only "$BEFORE" HEAD)"
  elif git rev-parse HEAD^ >/dev/null 2>&1; then
    changed="$(git diff --name-only HEAD^ HEAD)"
  else
    changed="$(git ls-files)"
  fi
  echo "Changed files in this push:"
  echo "$changed"
  if grep -qx "nekoray_version.txt" <<<"$changed"; then build=true; fi
  if grep -qx "release_admin.txt" <<<"$changed"; then admin=true; fi
fi
echo "build=$build admin=$admin"
{ echo "build=$build"; echo "admin=$admin"; } >> "$GITHUB_OUTPUT"

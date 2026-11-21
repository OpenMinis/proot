#!/bin/sh
# Host unit test of the delete_guard extension's pure helpers (no proot, no device).
set -e
cd "$(dirname "$0")"
out="${TMPDIR:-/tmp}/test-delete-guard.$$"
cc -Wall -Wextra -DDELETE_GUARD_PURE_ONLY -I../../src -o "$out" test-delete-guard.c
"$out"
rm -f "$out"

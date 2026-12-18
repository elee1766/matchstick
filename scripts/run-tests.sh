#!/bin/sh
# Run unit and integration tests in parallel with isolated nimcaches and
# clean, non-interleaved output.
set -e

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT

tests=""
for f in tests/test_*.nim tests/integration/test_*.nim; do
  [ -f "$f" ] && tests="$tests $f"
done

pids=""
idx=0
for f in $tests; do
  idx=$((idx + 1))
  name=$(basename "$f" .nim)
  log="$tmpdir/$idx.log"
  rcfile="$tmpdir/$idx.rc"
  (
    echo "=== $f ==="
    if nim c -r -d:noStatic --hints:off --warnings:off --nimcache:"nimcache/tests/$name" "$f"; then
      echo 0 > "$rcfile"
    else
      echo $? > "$rcfile"
    fi
  ) > "$log" 2>&1 &
  pids="$pids $!"
done

for pid in $pids; do
  wait "$pid" || true
done

failed=0
i=0
for f in $tests; do
  i=$((i + 1))
  cat "$tmpdir/$i.log"
  rc=$(cat "$tmpdir/$i.rc" 2>/dev/null || echo 1)
  if [ "$rc" -ne 0 ]; then
    failed=1
  fi
done

exit "$failed"

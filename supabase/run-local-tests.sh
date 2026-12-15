#!/usr/bin/env bash
# Builds a fresh local database with the live kiro-pos pieces the migrations touch, applies every Supabase migration
# twice (safe to re-run), then runs the backend and payment tests. Needs PostgreSQL 16+ on this machine.
# Usage: PGHOST=/tmp PGPORT=5433 PGUSER=postgres ./run-local-tests.sh
set -euo pipefail
cd "$(dirname "$0")"
P="psql -v ON_ERROR_STOP=1 -q -t"
$P -f tests/00_stubs.sql >/dev/null 2>&1
$P -f tests/01_vault_stub.sql >/dev/null 2>&1
for m in migrations/00*.sql; do $P -f "$m" >/dev/null; $P -f "$m" >/dev/null; done
fail=0
for t in tests/10_backend_tests.sql tests/20_payments_tests.sql; do
  out=$($P -f "$t" 2>&1 | grep -E "PASS|FAIL|passed|ERROR" || true)
  echo "== $t"; echo "$out"
  echo "$out" | grep -q " 0 failed" || fail=1
done
exit $fail

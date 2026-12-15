#!/usr/bin/env bash
# Builds a fresh local database with the live kiro-pos pieces 0007 touches, applies every Supabase migration
# twice (safe to re-run), then runs the backend tests. Needs PostgreSQL 16+ client and server on this machine.
# Usage: PGHOST=/tmp PGPORT=5433 PGUSER=postgres ./run-local-tests.sh
set -euo pipefail
cd "$(dirname "$0")"
P="psql -v ON_ERROR_STOP=1 -q -t"
$P -f tests/00_stubs.sql >/dev/null 2>&1
for m in migrations/0007_*.sql migrations/0008_*.sql; do $P -f "$m" >/dev/null 2>&1; $P -f "$m" >/dev/null 2>&1; done
out=$($P -f tests/10_backend_tests.sql 2>&1 | grep -E "PASS|FAIL|passed")
echo "$out"
echo "$out" | grep -q " 0 failed"

#!/usr/bin/env bash
# Builds a fresh local database with the live kiro-pos pieces the migrations touch, applies every Supabase migration
# twice (safe to re-run), then runs the backend and payment tests. Needs PostgreSQL 16+ on this machine.
# Usage: PGHOST=/tmp PGPORT=5433 PGUSER=postgres ./run-local-tests.sh
set -euo pipefail
cd "$(dirname "$0")"
P="psql -v ON_ERROR_STOP=1 -q -t"
fail=0
build() {
  $P -f tests/00_stubs.sql >/dev/null 2>&1
  $P -f tests/01_vault_stub.sql >/dev/null 2>&1
  for m in migrations/00*.sql; do $P -f "$m" >/dev/null; $P -f "$m" >/dev/null; done
  # Strict device log-ins (0029) start on a real date (1 Jan 2027 13:05 UTC). Most tests act as a person without a device
  # log-in, so the test database fixes that date far ahead; A3 and A6 switch strict mode on to test it.
  $P -c "update public.kiro_session_rule set strict_from = now() + interval '100 years' where id = 1" >/dev/null
}
# 10 and 20 share one database (20 uses the shops 10 makes); 30 gets a fresh one, so their people never clash.
build
for t in tests/10_backend_tests.sql tests/20_payments_tests.sql tests/30_founder_portal_tests.sql tests/40_team_role_tests.sql tests/50_shop_numbers_tests.sql tests/60_qr_devices_tests.sql tests/70_phonepe_tests.sql tests/80_account_deletion_tests.sql tests/90_licence_tests.sql tests/95_owner_otp_licence_tests.sql tests/96_table_qr_tests.sql tests/97_roles_limits_devices_tests.sql tests/98_cloud_sync_tests.sql tests/99_staff_logins_tests.sql tests/A0_self_signup_tests.sql tests/A1_plan_discounts_tests.sql tests/A2_live_sync_tests.sql tests/A3_device_sessions_tests.sql tests/A4_biometric_tests.sql tests/A5_portal_sales_attendance_tests.sql tests/A6_device_limits_tests.sql tests/A7_razorpay_switch_tests.sql tests/A8_table_calls_tests.sql tests/A9_table_waiters_tests.sql tests/A10_inventory_tests.sql tests/A11_table_sessions_tests.sql tests/A12_guest_details_tests.sql; do
  case "$t" in tests/30_*|tests/40_*|tests/50_*|tests/60_*|tests/70_*|tests/80_*|tests/90_*|tests/95_*|tests/96_*|tests/97_*|tests/98_*|tests/99_*|tests/A0_*|tests/A1_*|tests/A2_*|tests/A3_*|tests/A4_*|tests/A5_*|tests/A6_*|tests/A7_*|tests/A8_*|tests/A9_*|tests/A10_*|tests/A11_*|tests/A12_*) build; case "$t" in tests/70_*|tests/96_*) $P -f tests/10_backend_tests.sql >/dev/null 2>&1;; esac;; esac
  out=$($P -f "$t" 2>&1 | grep -E "PASS|FAIL|passed|ERROR" || true)
  echo "== $t"; echo "$out"
  echo "$out" | grep -q " 0 failed" || fail=1
done
# Edge Function tests (fake PhonePe / fake Paytm, real database): fresh build with the people from test 10.
for ft in phonepe paytm razorpay team bill_qr table handout staff account bio; do
  build; $P -f tests/10_backend_tests.sql >/dev/null 2>&1
  out=$(node --experimental-strip-types functions/tests/$ft.test.ts 2>/dev/null | grep -E "^FAIL|passed" || true)
  echo "== functions/tests/$ft.test.ts"; echo "$out"
  echo "$out" | grep -q " 0 failed" || fail=1
done
exit $fail

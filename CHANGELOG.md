# Changelog for kiro-database

All notable changes are recorded here. Versions follow semantic versioning.

## 0025 staff logins (2026-12-27)
- Staff sign in with a username (first name + shop number, like ravi12) and a 6-digit passcode the owner makes in
  the KIRO app (`staff_make_login`; also resets the passcode). Only a bcrypt hash is kept.
- Edge Function `staff` (JWT off): checks the passcode with `staff_login_check` (5 wrong lock it for 15 minutes; the
  same answer for an unknown username), makes and links the sign-in account once, returns a one-time sign-in token.
- `staff_login_action` (unlock, end) and `staff_logins` (usernames and locks for the Staff page).
- Tests: `tests/99_staff_logins_tests.sql` (45) and `functions/tests/staff.test.ts` (22).

## 0024 cloud sync (2026-12-27)
- `pos_push`: the app's list names are allowed as kinds; every role has its own list of what it may change
  (accountant, auditor and inventory included); bill and KOT counters merge (highest number wins); a bill number
  already used by another bill is refused with the reason `bill_number_taken` instead of failing the whole send;
  bad input is refused per change.
- New `pos_pull`: changes since a point in time, in pages, with the next point to ask from.
- Tests: `tests/98_cloud_sync_tests.sql` (51 checks, including the ones that must refuse).

## v1.0.0 (2026-11-05)
- Created from `kirotick/KIRO_POS` (commit `252de09`) with the full history of the files it owns.
- Added README, CONTRIBUTING, SECURITY, CODEOWNERS, pull request template, Dependabot and CI with pinned actions.

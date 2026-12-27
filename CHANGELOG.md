# Changelog for kiro-database

All notable changes are recorded here. Versions follow semantic versioning.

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

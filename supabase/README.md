# Supabase (kiro-pos project, Mumbai)

The KIRO POS v2 app stores shop data in the Supabase project **kiro-pos** (owner decision 15 Dec 2026).
This folder holds the Supabase migrations written from 15 Dec 2026 and their tests. Earlier Supabase migrations
(stage 5, phase 2, stage 1, 0005, 0006) are on the live project only; `tests/00_stubs.sql` copies the parts of them
that these migrations touch so the tests run on a plain local PostgreSQL.

| Migration | What it does | Live |
|---|---|---|
| 0007_pos_v2_backend | Staff roles fixed (C3, C4, H2, H3), staff PINs checked by the server (bcrypt, 5 tries then 15 min lock), shop data table `pos_records` with version checks, bill-number lock and history, KIRO admin functions that need two-step sign-in | Applied 15 Dec 2026 |
| 0008_trigger_functions_private | Trigger functions not callable through the API | Applied 15 Dec 2026 |

Test: `PGHOST=... PGPORT=... PGUSER=postgres ./run-local-tests.sh` (59 checks, about half are "must refuse").
Also checked on live inside a transaction that was rolled back (10 checks, no data left behind).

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

## 0009 Online bill payments with Razorpay (15 Dec 2026)
- Each shop connects its **own** Razorpay account, so customer money never passes through KIRO (no payment-aggregator licence needed).
- `shop_payment_accounts`: Key ID and mode only. The Key Secret is in Supabase Vault; no browser role can read it.
- `online_payments`: one row per payment link. Staff can read their shop's rows; only the Edge Function changes them.
- A payment is `paid` only when Razorpay reports the link paid with exactly the bill amount (one captured payment). Paid is final.
- Edge Function `functions/razorpay` (actions: connect, disconnect, create, status, cancel). Deployed live as `razorpay`, JWT required.
- Tests: `tests/20_payments_tests.sql` (40 database checks) and `functions/tests/razorpay.test.ts` (36 checks against the real local database and a fake Razorpay):
  `PGHOST=/tmp PGPORT=5433 PGUSER=postgres PGDATABASE=postgres node --experimental-strip-types functions/tests/razorpay.test.ts`

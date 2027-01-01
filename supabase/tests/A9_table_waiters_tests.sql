-- Tests for 0026_self_signup_pay.sql. Fresh database after 00_stubs.sql and every migration (twice).
\set ON_ERROR_STOP on
set client_min_messages = warning;
create temp table results (n serial, name text, ok boolean, info text);
grant all on results to public; grant usage on sequence results_n_seq to public;
create or replace function pg_temp.ok(name text, cond boolean, info text default '') returns void language sql as $$ insert into results(name, ok, info) values (name, coalesce(cond,false), info) $$;
create or replace function pg_temp.as_val(u text, q text) returns jsonb language plpgsql as $$
declare r jsonb;
begin
  perform set_config('request.jwt.claims', json_build_object('sub', u, 'aal', 'aal1', 'role', 'authenticated')::text, true);
  execute 'set local role authenticated';
  begin execute q into r; exception when others then execute 'reset role'; return jsonb_build_object('error', sqlerrm); end;
  execute 'reset role'; return r;
end $$;
create or replace function pg_temp.as_anon(q text) returns text language plpgsql as $$
begin
  execute 'set local role anon';
  begin execute q; exception when others then execute 'reset role'; return sqlerrm; end;
  execute 'reset role'; return null;
end $$;
create or replace function pg_temp.u(i int) returns text language sql as $$ select '00000000-0000-0000-0000-0000000088' || lpad(i::text, 2, '0') $$;
insert into public.plans (code, name, price_paise_monthly, max_counters) values ('pro','Pro',0,10) on conflict (code) do nothing;
insert into public.country_defaults (country_code, currency_code, currency_minor_unit, currency_symbol, locale, default_timezone, date_format, tax_system, tax_label, prices_include_tax, receipt_title, default_taxes)
values ('IN','INR',2,'₹','en-IN','Asia/Kolkata','DD/MM/YYYY','gst','GST',false,'Tax invoice','[{"name":"CGST","bp":250},{"name":"SGST","bp":250}]')
on conflict do nothing;
-- 1 new owner (confirmed), 2 not confirmed, 3 another new owner, 4 a staff-domain address, 5 a cashier elsewhere
insert into auth.users (id, email, email_confirmed_at) values
 (pg_temp.u(1)::uuid, 'Ravi@Cafe.in', now()), (pg_temp.u(2)::uuid, 'new2@t.in', null), (pg_temp.u(3)::uuid, 'new3@t.in', now()),
 (pg_temp.u(4)::uuid, 's-x@staff.kirobill.com', now()), (pg_temp.u(5)::uuid, 'cash5@t.in', now());
-- Tests for 0037 (1 Jan 2027): table waiters. A call goes to the table's waiter; after 2 minutes the manager gets it.
\set P1 '''{"owner_name":"Cal","shop_name":"Call Cafe","mobile":"9876543210","outlet_type":"cafe"}'''
create temp table m1 as select pg_temp.as_val(pg_temp.u(1), 'select public.signup_create_shop(' || quote_literal(:P1) || ')') j;
grant select on m1 to public;
create or replace function pg_temp.c1() returns text language sql as $$ select j->>'company_id' from m1 $$;
insert into auth.users (id, email, email_confirmed_at) select pg_temp.u(i)::uuid, 'cal' || i || '@t.in', now() from generate_series(5, 10) i on conflict (id) do nothing;
insert into public.staff (company_id, user_id, name, role, email) values
  (pg_temp.c1()::uuid, pg_temp.u(5)::uuid, 'Mani Manager', 'manager', 'cal5@t.in'), (pg_temp.c1()::uuid, pg_temp.u(6)::uuid, 'Cash Kumar', 'cashier', 'cal6@t.in'),
  (pg_temp.c1()::uuid, pg_temp.u(7)::uuid, 'Kitchen K', 'kitchen', 'cal7@t.in'), (pg_temp.c1()::uuid, pg_temp.u(8)::uuid, 'Acc A', 'accountant', 'cal8@t.in'),
  (pg_temp.c1()::uuid, pg_temp.u(9)::uuid, 'Ravi Waiter', 'waiter', 'cal9@t.in'), (pg_temp.c1()::uuid, pg_temp.u(10)::uuid, 'Suma Waiter', 'waiter', 'cal10@t.in');
update public.subscriptions set plan_code = 'pro', status = 'active', current_period_end = now() + interval '1 year' where company_id = pg_temp.c1()::uuid;
insert into public.qr_shops (company_id, enabled, mode) values (pg_temp.c1()::uuid, true, 'staff') on conflict (company_id) do update set enabled = true;
insert into public.qr_tables (company_id, table_id, name, token) values (pg_temp.c1()::uuid, 't9', 'T9', 'CALLTEST2345CALLTEST'), (pg_temp.c1()::uuid, 't5', 'T5', 'CALLFREE2345CALLFREE') on conflict do nothing;
create or replace function pg_temp.kh() returns text language sql as $$ select encode(sha256('guest-key-for-tests'::bytea), 'hex') $$;
create or replace function pg_temp.calls(u int) returns jsonb language sql as $$ select pg_temp.as_val(pg_temp.u(u), format('select public.qr_calls(%L::uuid)', pg_temp.c1())) $$;
create or replace function pg_temp.has(u int, k text) returns boolean language sql as $$ select exists (select 1 from jsonb_array_elements(case when jsonb_typeof(pg_temp.calls(u)) = 'array' then pg_temp.calls(u) else '[]' end) e where e->>'kind' = k) $$;
create or replace function pg_temp.ring(u int, k text) returns boolean language sql as $$ select exists (select 1 from jsonb_array_elements(case when jsonb_typeof(pg_temp.calls(u)) = 'array' then pg_temp.calls(u) else '[]' end) e where e->>'kind' = k and (e->>'ring')::boolean) $$;

-- The card
select pg_temp.ok('owner sees the card and may edit', (pg_temp.as_val(pg_temp.u(1), format('select public.qr_waiters(%L::uuid)', pg_temp.c1())))->>'canEdit' = 'true');
select pg_temp.ok('the card lists waiters, cashier, manager and owner (not kitchen or accountant)',
  (select count(*) = 5 from jsonb_array_elements((pg_temp.as_val(pg_temp.u(1), format('select public.qr_waiters(%L::uuid)', pg_temp.c1())))->'people') e) and
  not exists (select 1 from jsonb_array_elements((pg_temp.as_val(pg_temp.u(1), format('select public.qr_waiters(%L::uuid)', pg_temp.c1())))->'people') e where e->>'role' in ('kitchen', 'accountant')));
select pg_temp.ok('a waiter sees the card but may not edit', (pg_temp.as_val(pg_temp.u(9), format('select public.qr_waiters(%L::uuid)', pg_temp.c1())))->>'canEdit' = 'false');
select pg_temp.ok('MUST REFUSE: a waiter cannot change who looks after a table', pg_temp.as_val(pg_temp.u(9), format('select public.qr_waiter_set(%L::uuid, %L, %L::uuid)', pg_temp.c1(), 't9', pg_temp.u(9)))::text like '%not_allowed%');
select pg_temp.ok('MUST REFUSE: the kitchen cannot see the card', pg_temp.as_val(pg_temp.u(7), format('select public.qr_waiters(%L::uuid)', pg_temp.c1()))::text like '%not_allowed%');
select pg_temp.ok('MUST REFUSE: the kitchen person cannot be picked', pg_temp.as_val(pg_temp.u(1), format('select public.qr_waiter_set(%L::uuid, %L, %L::uuid)', pg_temp.c1(), 't9', pg_temp.u(7)))::text like '%pick a waiter%');
select pg_temp.ok('MUST REFUSE: another shop''s owner cannot change it', pg_temp.as_val(pg_temp.u(2), format('select public.qr_waiter_set(%L::uuid, %L, %L::uuid)', pg_temp.c1(), 't9', pg_temp.u(2)))::text like '%not_allowed%');
select pg_temp.ok('MUST REFUSE: a bad table id', pg_temp.as_val(pg_temp.u(1), format('select public.qr_waiter_set(%L::uuid, %L, %L::uuid)', pg_temp.c1(), 't 9;drop', pg_temp.u(9)))::text like '%invalid_input%');
select pg_temp.ok('manager sets Ravi on table T9', (pg_temp.as_val(pg_temp.u(5), format('select public.qr_waiter_set(%L::uuid, %L, %L::uuid)', pg_temp.c1(), 't9', pg_temp.u(9))))->>'ok' = 'true');
select pg_temp.ok('the change is in the audit log', exists (select 1 from public.audit_log where company_id = pg_temp.c1()::uuid and action = 'Table waiter changed' and detail like '%t9%Ravi Waiter%'));
select pg_temp.ok('the card shows Ravi on T9', exists (select 1 from jsonb_array_elements((pg_temp.as_val(pg_temp.u(1), format('select public.qr_waiters(%L::uuid)', pg_temp.c1())))->'tables') e where e->>'tableId' = 't9' and e->>'name' = 'Ravi Waiter'));
select pg_temp.ok('MUST REFUSE: nobody reads the table directly', pg_temp.as_val(pg_temp.u(1), 'select to_jsonb(count(*)) from public.table_waiters')::text like '%permission denied%');

-- A call from T9 (Ravi's table)
create temp table c1 as select public.qr_call('CALLTEST2345CALLTEST', 'water', pg_temp.kh(), 'bottle') j; grant select on c1 to public;
create or replace function pg_temp.cid() returns text language sql as $$ select j->>'id' from c1 $$;
select pg_temp.ok('the call remembers Ravi', (select assigned_to = pg_temp.u(9)::uuid from public.guest_calls where id = pg_temp.cid()::uuid));
select pg_temp.ok('Ravi sees and rings for it', pg_temp.ring(9, 'water'));
select pg_temp.ok('Suma (another waiter) does NOT see it', not pg_temp.has(10, 'water'));
select pg_temp.ok('the cashier does NOT see it', not pg_temp.has(6, 'water'));
select pg_temp.ok('the manager sees it quietly (no ring in the first 2 minutes)', pg_temp.has(5, 'water') and not pg_temp.ring(5, 'water'));
select pg_temp.ok('the owner sees it quietly too', pg_temp.has(1, 'water') and not pg_temp.ring(1, 'water'));
select pg_temp.ok('the list says whose table it is', exists (select 1 from jsonb_array_elements(pg_temp.calls(5)) e where e->>'assignedName' = 'Ravi Waiter' and e->>'escalated' = 'false'));
select pg_temp.ok('MUST REFUSE: Suma cannot take Ravi''s call', pg_temp.as_val(pg_temp.u(10), format('select public.qr_call_ack(%L::uuid)', pg_temp.cid()))::text like '%not_allowed%');
-- 2 minutes pass with no answer
update public.guest_calls set created_at = now() - interval '130 seconds' where id = pg_temp.cid()::uuid;
select pg_temp.ok('after 2 minutes: escalated, the manager rings', pg_temp.ring(5, 'water') and exists (select 1 from jsonb_array_elements(pg_temp.calls(5)) e where (e->>'escalated')::boolean));
select pg_temp.ok('after 2 minutes: the owner rings too', pg_temp.ring(1, 'water'));
select pg_temp.ok('after 2 minutes: Suma still does not see it', not pg_temp.has(10, 'water'));
select pg_temp.ok('the manager takes it', (pg_temp.as_val(pg_temp.u(5), format('select public.qr_call_ack(%L::uuid)', pg_temp.cid())))->>'ackName' = 'Mani Manager');
select pg_temp.ok('once taken nobody rings for it', not pg_temp.ring(9, 'water') and not pg_temp.ring(5, 'water'));
select pg_temp.ok('Ravi can still close it (Done)', (pg_temp.as_val(pg_temp.u(9), format('select public.qr_call_done(%L::uuid)', pg_temp.cid())))->>'status' = 'done');

-- T5 has nobody: everyone gets it at once (as before)
select public.qr_call('CALLFREE2345CALLFREE', 'waiter', pg_temp.kh(), null);
select pg_temp.ok('unassigned table: both waiters ring', pg_temp.ring(9, 'waiter') and pg_temp.ring(10, 'waiter'));
select pg_temp.ok('unassigned table: cashier and manager ring', pg_temp.ring(6, 'waiter') and pg_temp.ring(5, 'waiter'));
-- Manager calls stay with managers even on an assigned table
select public.qr_call('CALLTEST2345CALLTEST', 'manager', pg_temp.kh(), null);
select pg_temp.ok('Call the manager on Ravi''s table: not given to Ravi', not pg_temp.has(9, 'manager') and pg_temp.ring(5, 'manager'));
-- Clearing the table, and a waiter who leaves
create temp table clr as select pg_temp.as_val(pg_temp.u(1), format('select public.qr_waiter_set(%L::uuid, %L, null)', pg_temp.c1(), 't9')) j;
select pg_temp.ok('owner clears T9', (select j->>'ok' = 'true' from clr) and not exists (select 1 from public.table_waiters where table_id = 't9'), (select j::text from clr));
select pg_temp.as_val(pg_temp.u(1), format('select public.qr_waiter_set(%L::uuid, %L, %L::uuid)', pg_temp.c1(), 't5', pg_temp.u(10)));
update public.staff set active = false where user_id = pg_temp.u(10)::uuid;
select public.qr_call('CALLFREE2345CALLFREE', 'bill', pg_temp.kh(), 'cash');
select pg_temp.ok('a waiter who left is skipped: the call goes to everyone', (select assigned_to is null from public.guest_calls where table_id = 't5' and kind = 'bill') and pg_temp.ring(9, 'bill'));
select n, case when ok then 'PASS' else 'FAIL' end as result, name, info from results order by n;
select count(*) filter (where ok) || ' passed, ' || count(*) filter (where not ok) || ' failed' as summary from results;

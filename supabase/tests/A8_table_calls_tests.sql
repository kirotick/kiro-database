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
-- Tests for 0035 (1 Jan 2027): who may make, see and answer table calls. (The guest flow is tested end to end in
-- functions/tests/table.test.ts.)
\set P1 '''{"owner_name":"Cal","shop_name":"Call Cafe","mobile":"9876543210","outlet_type":"cafe"}'''
create temp table m1 as select pg_temp.as_val(pg_temp.u(1), 'select public.signup_create_shop(' || quote_literal(:P1) || ')') j;
grant select on m1 to public;
create or replace function pg_temp.c1() returns text language sql as $$ select j->>'company_id' from m1 $$;
insert into auth.users (id, email, email_confirmed_at) select pg_temp.u(i)::uuid, 'cal' || i || '@t.in', now() from generate_series(5, 8) i on conflict (id) do nothing;
insert into public.staff (company_id, user_id, name, role, email) values
  (pg_temp.c1()::uuid, pg_temp.u(5)::uuid, 'Mani Manager', 'manager', 'cal5@t.in'), (pg_temp.c1()::uuid, pg_temp.u(6)::uuid, 'Cash Kumar', 'cashier', 'cal6@t.in'),
  (pg_temp.c1()::uuid, pg_temp.u(7)::uuid, 'Kitchen K', 'kitchen', 'cal7@t.in'), (pg_temp.c1()::uuid, pg_temp.u(8)::uuid, 'Acc A', 'accountant', 'cal8@t.in');
update public.subscriptions set plan_code = 'pro', status = 'active', current_period_end = now() + interval '1 year' where company_id = pg_temp.c1()::uuid;
insert into public.qr_shops (company_id, enabled, mode) values (pg_temp.c1()::uuid, true, 'staff') on conflict (company_id) do update set enabled = true;
insert into public.qr_tables (company_id, table_id, name, token) values (pg_temp.c1()::uuid, 't9', 'T9', 'CALLTEST2345CALLTEST') on conflict do nothing;
create or replace function pg_temp.kh() returns text language sql as $$ select encode(sha256('guest-key-for-tests'::bytea), 'hex') $$;
create temp table c1 as select public.qr_call('CALLTEST2345CALLTEST', 'waiter', pg_temp.kh()) j; grant select on c1 to public;
create or replace function pg_temp.cid() returns text language sql as $$ select j->>'id' from c1 $$;

select pg_temp.ok('a call is made (server side)', (select j->>'ok' = 'true' and j->>'status' = 'open' from c1), (select j::text from c1));
select pg_temp.ok('owner sees calls', jsonb_array_length(pg_temp.as_val(pg_temp.u(1), format('select public.qr_calls(%L::uuid)', pg_temp.c1()))::jsonb) = 1);
select pg_temp.ok('manager sees calls', jsonb_array_length(pg_temp.as_val(pg_temp.u(5), format('select public.qr_calls(%L::uuid)', pg_temp.c1()))::jsonb) = 1);
select pg_temp.ok('cashier sees calls', jsonb_array_length(pg_temp.as_val(pg_temp.u(6), format('select public.qr_calls(%L::uuid)', pg_temp.c1()))::jsonb) = 1);
select pg_temp.ok('MUST REFUSE: kitchen does not see calls', pg_temp.as_val(pg_temp.u(7), format('select public.qr_calls(%L::uuid)', pg_temp.c1()))::text like '%not_allowed%');
select pg_temp.ok('MUST REFUSE: accountant does not see calls', pg_temp.as_val(pg_temp.u(8), format('select public.qr_calls(%L::uuid)', pg_temp.c1()))::text like '%not_allowed%');
select pg_temp.ok('MUST REFUSE: another shop''s owner cannot answer', pg_temp.as_val(pg_temp.u(2), format('select public.qr_call_ack(%L::uuid)', pg_temp.cid()))::text like '%not_allowed%');
select pg_temp.ok('cashier answers: "I''m going" with the cashier''s name', (pg_temp.as_val(pg_temp.u(6), format('select public.qr_call_ack(%L::uuid)', pg_temp.cid()))::jsonb)->>'ackName' = 'Cash Kumar');
select pg_temp.ok('MUST REFUSE: anon cannot make a call directly', pg_temp.as_anon('select public.qr_call(''CALLTEST2345CALLTEST'', ''water'', ''' || pg_temp.kh() || ''')') like '%permission denied%');
select pg_temp.ok('MUST REFUSE: a signed-in person cannot make a call directly (only the server function)', pg_temp.as_val(pg_temp.u(1), 'select public.qr_call(''CALLTEST2345CALLTEST'', ''water'', ''' || pg_temp.kh() || ''')')::text like '%permission denied%');
select pg_temp.ok('MUST REFUSE: a signed-in person cannot read a guest''s call status directly', pg_temp.as_val(pg_temp.u(1), format('select public.qr_call_status(%L::uuid, %L)', pg_temp.cid(), pg_temp.kh()))::text like '%permission denied%');
select pg_temp.ok('MUST REFUSE: anon cannot list calls', pg_temp.as_anon(format('select public.qr_calls(%L::uuid)', pg_temp.c1())) like '%permission denied%');
select pg_temp.ok('MUST REFUSE: nobody reads the calls table directly', pg_temp.as_val(pg_temp.u(1), 'select to_jsonb(count(*)) from public.guest_calls')::text like '%permission denied%');
select pg_temp.ok('MUST REFUSE: a bad phone key is refused', (public.qr_call('CALLTEST2345CALLTEST', 'bill', 'not-a-hash'))->>'error' = 'not_found');
select pg_temp.ok('the table is RLS-protected with no policies', (select relrowsecurity from pg_class where oid = 'public.guest_calls'::regclass) and not exists (select 1 from pg_policies where tablename = 'guest_calls'));

-- 0036: Call the manager; water and bill choices.
create temp table c2 as select public.qr_call('CALLTEST2345CALLTEST', 'manager', pg_temp.kh(), null) j; grant select on c2 to public;
create or replace function pg_temp.mid() returns text language sql as $$ select j->>'id' from c2 $$;
select pg_temp.ok('0036: a manager call is made', (select j->>'ok' = 'true' and j->>'kind' = 'manager' from c2), (select j::text from c2));
select pg_temp.ok('0036: water with a choice (bottled)', (public.qr_call('CALLTEST2345CALLTEST', 'water', pg_temp.kh(), 'bottle'))->>'detail' = 'bottle');
select pg_temp.ok('0036: asking water again with a new choice updates it (warm)', (public.qr_call('CALLTEST2345CALLTEST', 'water', pg_temp.kh(), 'warm'))->>'detail' = 'warm');
select pg_temp.ok('0036: the bill with how they pay (UPI)', (public.qr_call('CALLTEST2345CALLTEST', 'bill', pg_temp.kh(), 'upi'))->>'detail' = 'upi');
select pg_temp.ok('0036 MUST REFUSE: a bill choice on water', (public.qr_call('CALLTEST2345CALLTEST', 'water', pg_temp.kh(), 'upi'))->>'error' = 'bad_kind');
select pg_temp.ok('0036 MUST REFUSE: made-up text as a choice', (public.qr_call('CALLTEST2345CALLTEST', 'bill', pg_temp.kh(), '<script>'))->>'error' = 'bad_kind');
select pg_temp.ok('0036 MUST REFUSE: a choice on a waiter call', (public.qr_call('CALLTEST2345CALLTEST', 'waiter', pg_temp.kh(), 'cash'))->>'error' = 'bad_kind');
select pg_temp.ok('0036 MUST REFUSE: an unknown kind', (public.qr_call('CALLTEST2345CALLTEST', 'chef', pg_temp.kh(), null))->>'error' = 'bad_kind');
select pg_temp.ok('0036: the table cannot hold a wrong choice even by direct write', (select count(*) = 0 from public.guest_calls where detail is not null and not public.qr_call_detail_ok(kind, detail)));
select pg_temp.ok('0036: the guest sees their choice in the status', (public.qr_call_status((select id from public.guest_calls where kind = 'bill' and status = 'open' limit 1), pg_temp.kh()))->>'detail' = 'upi');
select pg_temp.ok('0036: staff list shows the choice', exists (select 1 from jsonb_array_elements(pg_temp.as_val(pg_temp.u(6), format('select public.qr_calls(%L::uuid)', pg_temp.c1()))) e where e->>'kind' = 'water' and e->>'detail' = 'warm'));
select pg_temp.ok('0036: cashier does NOT see the manager call', not exists (select 1 from jsonb_array_elements(pg_temp.as_val(pg_temp.u(6), format('select public.qr_calls(%L::uuid)', pg_temp.c1()))) e where e->>'kind' = 'manager'));
select pg_temp.ok('0036: owner sees the manager call', exists (select 1 from jsonb_array_elements(pg_temp.as_val(pg_temp.u(1), format('select public.qr_calls(%L::uuid)', pg_temp.c1()))) e where e->>'kind' = 'manager'));
select pg_temp.ok('0036 MUST REFUSE: cashier cannot answer the manager call', pg_temp.as_val(pg_temp.u(6), format('select public.qr_call_ack(%L::uuid)', pg_temp.mid()))::text like '%not_allowed%');
select pg_temp.ok('0036 MUST REFUSE: cashier cannot close the manager call', pg_temp.as_val(pg_temp.u(6), format('select public.qr_call_done(%L::uuid)', pg_temp.mid()))::text like '%not_allowed%');
select pg_temp.ok('0036: manager answers the manager call with their name', (pg_temp.as_val(pg_temp.u(5), format('select public.qr_call_ack(%L::uuid)', pg_temp.mid())))->>'ackName' = 'Mani Manager');
select pg_temp.ok('0036: guest sees the manager''s first name', (public.qr_call_status(pg_temp.mid()::uuid, pg_temp.kh()))->>'name' = 'Mani');
select pg_temp.ok('0036: manager closes it', (pg_temp.as_val(pg_temp.u(5), format('select public.qr_call_done(%L::uuid)', pg_temp.mid())))->>'status' = 'done');
select pg_temp.ok('0036: the old 3-part call still works (server before/after the update)', (public.qr_call('CALLTEST2345CALLTEST', 'manager', pg_temp.kh()))->>'ok' = 'true');
select pg_temp.ok('0036 MUST REFUSE: anon cannot use the new call', pg_temp.as_anon('select public.qr_call(''CALLTEST2345CALLTEST'', ''water'', ''' || pg_temp.kh() || ''', ''normal'')') like '%permission denied%');
select n, case when ok then 'PASS' else 'FAIL' end as result, name, info from results order by n;
select count(*) filter (where ok) || ' passed, ' || count(*) filter (where not ok) || ' failed' as summary from results;

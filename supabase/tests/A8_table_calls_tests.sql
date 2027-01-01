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
select n, case when ok then 'PASS' else 'FAIL' end as result, name, info from results order by n;
select count(*) filter (where ok) || ' passed, ' || count(*) filter (where not ok) || ' failed' as summary from results;

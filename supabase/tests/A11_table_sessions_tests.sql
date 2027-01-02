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
-- Tests for 0039 (2 Jan 2027): secure QR table sessions. Each scenario from the owner's spec is named in the test.
\set P1 '''{"owner_name":"Cal","shop_name":"Call Cafe","mobile":"9876543210","outlet_type":"cafe"}'''
create temp table m1 as select pg_temp.as_val(pg_temp.u(1), 'select public.signup_create_shop(' || quote_literal(:P1) || ')') j;
grant select on m1 to public;
create or replace function pg_temp.c1() returns text language sql as $$ select j->>'company_id' from m1 $$;
insert into auth.users (id, email, email_confirmed_at) select pg_temp.u(i)::uuid, 'cal' || i || '@t.in', now() from generate_series(5, 9) i on conflict (id) do nothing;
insert into public.staff (company_id, user_id, name, role, email) values
  (pg_temp.c1()::uuid, pg_temp.u(5)::uuid, 'Mani Manager', 'manager', 'cal5@t.in'), (pg_temp.c1()::uuid, pg_temp.u(6)::uuid, 'Cash Kumar', 'cashier', 'cal6@t.in'),
  (pg_temp.c1()::uuid, pg_temp.u(7)::uuid, 'Kitchen K', 'kitchen', 'cal7@t.in'), (pg_temp.c1()::uuid, pg_temp.u(8)::uuid, 'Acc A', 'accountant', 'cal8@t.in'),
  (pg_temp.c1()::uuid, pg_temp.u(9)::uuid, 'Ravi Waiter', 'waiter', 'cal9@t.in');
update public.subscriptions set plan_code = 'pro', status = 'active', current_period_end = now() + interval '1 year' where company_id = pg_temp.c1()::uuid;

-- A second shop with the SAME table name T9 (spec test 9: restaurants with identical table numbers)
\set P3 '''{"owner_name":"Other","shop_name":"Other Cafe","mobile":"9876543211","outlet_type":"cafe"}'''
create temp table m3 as select pg_temp.as_val(pg_temp.u(3), 'select public.signup_create_shop(' || quote_literal(:P3) || ')') j;
grant select on m3 to public;
create or replace function pg_temp.c3() returns text language sql as $$ select j->>'company_id' from m3 $$;
update public.subscriptions set plan_code = 'pro', status = 'active', current_period_end = now() + interval '1 year' where company_id = pg_temp.c3()::uuid;
insert into public.qr_shops (company_id, enabled, mode) values (pg_temp.c1()::uuid, true, 'staff'), (pg_temp.c3()::uuid, true, 'staff') on conflict (company_id) do update set enabled = true;
insert into public.qr_tables (company_id, table_id, name, token) values (pg_temp.c1()::uuid, 't9', 'T9', 'SESSTEST2345SESSTEST'), (pg_temp.c3()::uuid, 't9', 'T9', 'XTHERSHP2345XTHERSHP') on conflict do nothing;
create or replace function pg_temp.k(x text) returns text language sql as $$ select encode(sha256(('phone-' || x)::bytea), 'hex') $$;
create or replace function pg_temp.join(x text) returns jsonb language sql as $$ select public.qr_join('SESSTEST2345SESSTEST', pg_temp.k(x), 'iPhone ' || x) $$;
create or replace function pg_temp.place(x text, idem text) returns jsonb language sql as $$
  select public.qr_place('SESSTEST2345SESSTEST', '[{"itemId":"d1","qty":1}]'::jsonb, 20000, '', idem, pg_temp.k('order-' || idem), case when x is null then null else pg_temp.k(x) end) $$;
create or replace function pg_temp.dev(x text) returns text language sql as $$
  select d.id::text from public.session_devices d where d.key_hash = pg_temp.k(x) order by d.requested_at desc limit 1 $$;
create or replace function pg_temp.live() returns int language sql as $$
  select count(*)::int from public.table_sessions s join public.qr_tables t on t.id = s.qr_table_id where t.token = 'SESSTEST2345SESSTEST' and s.status in ('requested', 'open') $$;
create or replace function pg_temp.q(u int, sqlt text) returns jsonb language sql as $$ select pg_temp.as_val(pg_temp.u(u), sqlt) $$;

-- Phone check off (the default): nothing changes for the shop
select pg_temp.ok('check off by default: join says no check is needed', (pg_temp.join('A'))->>'check' = 'false');
select pg_temp.ok('check off: an order works as before (no session)', (pg_temp.place(null, 'ordoff01'))->>'ok' = 'true');
select pg_temp.ok('MUST REFUSE: a cashier cannot turn the phone check on', pg_temp.q(6, format('select public.qr_set_check_phones(%L::uuid, true)', pg_temp.c1()))::text like '%not_allowed%');
select pg_temp.ok('the manager turns the phone check on', (pg_temp.q(5, format('select public.qr_set_check_phones(%L::uuid, true)', pg_temp.c1())))->>'checkPhones' = 'true');
select pg_temp.ok('turning it on is in the audit log', exists (select 1 from public.audit_log where company_id = pg_temp.c1()::uuid and action = 'QR phone check on'));

-- Spec 3: a person with only the QR (e.g. an old screenshot) cannot order
select pg_temp.ok('spec 3: MUST REFUSE an order with no phone secret (closed table)', (pg_temp.place(null, 'ord00001'))->>'error' = 'table_closed');
select pg_temp.ok('spec 3: MUST REFUSE the old 6-part call too', (public.qr_place('SESSTEST2345SESSTEST', '[{"itemId":"d1","qty":1}]'::jsonb, 20000, '', 'ord00002', pg_temp.k('x')))->>'error' = 'table_closed');

-- A guest asks; the table waits for staff
create temp table j1 as select pg_temp.join('A') j; grant select on j1 to public;
select pg_temp.ok('a guest taps Start ordering: the table is requested and the phone waits', (select j->>'session' = 'requested' and j->>'device' = 'waiting' from j1), (select j::text from j1));
select pg_temp.ok('asking again from the same phone finds the same request', (pg_temp.join('A'))->>'again' = 'true' and pg_temp.live() = 1);
select pg_temp.ok('MUST REFUSE: a waiting phone cannot order yet', (pg_temp.place('A', 'ord00003'))->>'error' = 'table_closed');
-- Spec 1: two customers asking at the same moment end up in ONE session
select pg_temp.join('B');
select pg_temp.ok('spec 1: two phones asking for the same table make one session, not two', pg_temp.live() = 1
  and (select count(*) from public.session_devices d join public.table_sessions s on s.id = d.session_id where s.status = 'requested') = 2);
do $$ begin
  begin
    insert into public.table_sessions (company_id, qr_table_id, table_id, table_name, status)
    select company_id, qr_table_id, table_id, table_name, 'requested' from public.table_sessions where status = 'requested' limit 1;
    perform pg_temp.ok('spec 1: MUST REFUSE a second live session (unique rule)', false);
  exception when unique_violation then perform pg_temp.ok('spec 1: MUST REFUSE a second live session (unique rule)', true); end;
end $$;

-- Staff see and answer
create temp table l1 as select pg_temp.q(9, format('select public.qr_sessions(%L::uuid)', pg_temp.c1())) j; grant select on l1 to public;
select pg_temp.ok('the captain sees Table T9 asking, with 2 waiting phones', (select jsonb_array_length(j->'sessions') = 1 and (j->'sessions'->0->>'status') = 'requested'
  and jsonb_array_length(j->'sessions'->0->'devices') = 2 from l1), (select j::text from l1));
select pg_temp.ok('MUST REFUSE: the kitchen cannot allow phones', pg_temp.q(7, format('select public.qr_device_decide(%L::uuid, true)', pg_temp.dev('A')))::text like '%not_allowed%');
select pg_temp.ok('MUST REFUSE: another shop''s owner cannot allow this shop''s phone (IDOR)', pg_temp.q(3, format('select public.qr_device_decide(%L::uuid, true)', pg_temp.dev('A')))::text like '%not_allowed%');
select pg_temp.ok('MUST REFUSE: another shop''s owner cannot list this shop''s tables', pg_temp.q(3, format('select public.qr_sessions(%L::uuid)', pg_temp.c1()))::text like '%not_allowed%');
create temp table a1 as select pg_temp.q(9, format('select public.qr_device_decide(%L::uuid, true)', pg_temp.dev('A'))) j; grant select on a1 to public;
select pg_temp.ok('the captain allows phone A: the table opens', (select j->>'status' = 'allowed' from a1) and (select status = 'open' and opened_name = 'Ravi Waiter' from public.table_sessions where status <> 'closed'));
select pg_temp.ok('opening the table is in the audit log', exists (select 1 from public.audit_log where action = 'QR table opened' and detail like 'Table T9%'));
select pg_temp.ok('a second answer for the same phone is refused (another staff already answered)', (pg_temp.q(6, format('select public.qr_device_decide(%L::uuid, false)', pg_temp.dev('A'))))->>'ok' = 'false');
select pg_temp.ok('the guest''s phone sees it is allowed, and by whom', (public.qr_join_status('SESSTEST2345SESSTEST', pg_temp.k('A')))->>'device' = 'allowed'
  and (public.qr_join_status('SESSTEST2345SESSTEST', pg_temp.k('A')))->>'by' = 'Ravi');

-- Orders
create temp table o1 as select pg_temp.place('A', 'ord00004') j; grant select on o1 to public;
select pg_temp.ok('phone A orders: accepted and tied to the session and phone', (select j->>'ok' = 'true' from o1)
  and (select session_id is not null and device_id = pg_temp.dev('A')::uuid from public.guest_orders where id = (select (j->>'id')::uuid from o1)));
select pg_temp.ok('spec 8: the same order sent twice comes back once', (pg_temp.place('A', 'ord00004'))->>'again' = 'true' and (select count(*) = 1 from public.guest_orders where idem = 'ord00004'));
select pg_temp.ok('MUST REFUSE: phone B (still waiting) cannot order', (pg_temp.place('B', 'ord00005'))->>'error' = 'phone_not_allowed');
select pg_temp.ok('MUST REFUSE: a made-up phone secret cannot order', (pg_temp.place('ZZ', 'ord00006'))->>'error' = 'phone_not_allowed');
-- Spec 2: several legitimate customers at one table
select pg_temp.q(6, format('select public.qr_device_decide(%L::uuid, true)', pg_temp.dev('B')));
select pg_temp.ok('spec 2: a second guest (B) is allowed and orders too', (pg_temp.place('B', 'ord00007'))->>'ok' = 'true');
-- A stranger is refused
select pg_temp.join('X');
select pg_temp.q(9, format('select public.qr_device_decide(%L::uuid, false)', pg_temp.dev('X')));
select pg_temp.ok('a stranger''s phone is not allowed: it cannot order', (pg_temp.place('X', 'ord00008'))->>'error' = 'phone_not_allowed');
select pg_temp.ok('the refused phone stays refused when it asks again', (pg_temp.join('X'))->>'device' = 'denied');
select pg_temp.ok('refusing a phone is in the audit log', exists (select 1 from public.audit_log where action = 'QR phone not allowed'));
-- Revoke a suspicious phone
select pg_temp.q(5, format('select public.qr_device_revoke(%L::uuid)', pg_temp.dev('B')));
select pg_temp.ok('a removed phone cannot order any more', (pg_temp.place('B', 'ord00009'))->>'error' = 'phone_not_allowed');
select pg_temp.ok('MUST REFUSE: the kitchen cannot remove phones', pg_temp.q(7, format('select public.qr_device_revoke(%L::uuid)', pg_temp.dev('A')))::text like '%not_allowed%');
select pg_temp.ok('the staff list shows only phones still at the table', (select jsonb_array_length(j->'sessions'->0->'devices') = 1 from (select pg_temp.q(9, format('select public.qr_sessions(%L::uuid)', pg_temp.c1())) j) x));

-- Spec 10 + 5: staff close the table while guests are still connected
create temp table cl as select pg_temp.q(6, format('select public.qr_session_close(%L::uuid, %L)', (select id from public.table_sessions where status = 'open'), 'paid')) j; grant select on cl to public;
select pg_temp.ok('spec 10: staff close the table with phones still connected', (select j->>'ok' = 'true' from cl) and pg_temp.live() = 0
  and not exists (select 1 from public.session_devices where status in ('waiting', 'allowed')));
select pg_temp.ok('spec 5: MUST REFUSE an order after the table is closed', (pg_temp.place('A', 'ord00010'))->>'error' = 'table_closed');
select pg_temp.ok('closing is in the audit log', exists (select 1 from public.audit_log where action = 'QR table closed' and detail = 'Table T9 (paid)'));
select pg_temp.ok('the guest''s phone sees the table is closed', (public.qr_join_status('SESSTEST2345SESSTEST', pg_temp.k('A')))->>'session' = 'closed');
-- Spec 4: the old session's secret is useless; the same QR starts a new session
create temp table j2 as select pg_temp.join('A') j; grant select on j2 to public;
select pg_temp.ok('spec 4: the same QR starts a brand-new session; the old phone must be allowed again', (select j->>'session' = 'requested' and j->>'device' = 'waiting' and j->>'again' = 'false' from j2));
select pg_temp.ok('spec 4: MUST REFUSE the old secret in the new session until allowed', (pg_temp.place('A', 'ord00011'))->>'error' = 'table_closed');
select pg_temp.ok('two sessions exist for the table: one closed, one requested', (select count(*) = 2 from public.table_sessions s join public.qr_tables t on t.id = s.qr_table_id where t.token = 'SESSTEST2345SESSTEST'));

-- Expiry
update public.table_sessions set requested_at = now() - interval '20 minutes' where status = 'requested';
create temp table ex1 as select pg_temp.q(9, format('select public.qr_sessions(%L::uuid)', pg_temp.c1())) j; grant select on ex1 to public;
select pg_temp.ok('an unanswered request closes after 15 minutes', (select jsonb_array_length(j->'sessions') = 0 from ex1)
  and exists (select 1 from public.table_sessions where close_reason = 'no_answer'), (select j::text from ex1));
select pg_temp.join('C'); select pg_temp.q(9, format('select public.qr_device_decide(%L::uuid, true)', pg_temp.dev('C')));
update public.table_sessions set last_activity = now() - interval '5 hours' where status = 'open';
create temp table ex2 as select pg_temp.place('C', 'ord00012') j; grant select on ex2 to public;
select pg_temp.ok('an open table with no activity for 4 hours closes by itself', (select j->>'error' = 'table_closed' from ex2) and exists (select 1 from public.table_sessions where close_reason = 'idle'), (select j::text from ex2));

-- Spec 9: same table name in another shop is a separate table
select pg_temp.ok('spec 9: join at the other shop''s T9 says no check (its switch is off)', (public.qr_join('XTHERSHP2345XTHERSHP', pg_temp.k('A'), 'x'))->>'check' = 'false');
update public.qr_shops set check_phones = true where company_id = pg_temp.c3()::uuid;
select public.qr_join('XTHERSHP2345XTHERSHP', pg_temp.k('A'), 'x');
select pg_temp.ok('spec 9: the other shop''s T9 gets its own session, not this shop''s', (select count(*) = 1 from public.table_sessions where company_id = pg_temp.c3()::uuid and status = 'requested')
  and not exists (select 1 from jsonb_array_elements((pg_temp.q(9, format('select public.qr_sessions(%L::uuid)', pg_temp.c1())))->'sessions') e where e->>'tableName' = 'T9' and e->>'status' = 'requested'
    and exists (select 1 from public.table_sessions s where s.id = (e->>'id')::uuid and s.company_id = pg_temp.c3()::uuid)));

-- Flood limits (spec 6 adapted: no PIN to guess; asking again and again is limited)
select pg_temp.join('F' || i) from generate_series(1, 14) i;
select pg_temp.ok('spec 6: too many new phones from one table in 10 minutes are refused', (pg_temp.join('F99'))->>'error' in ('too_many_calls', 'too_many_phones'));
select pg_temp.ok('MUST REFUSE a bad phone secret shape', (public.qr_join('SESSTEST2345SESSTEST', 'not-a-hash', 'x'))->>'error' = 'not_found');
select pg_temp.ok('MUST REFUSE an unknown QR', (public.qr_join('NXPENXPE2345NXPENXPE', pg_temp.k('A'), 'x'))->>'error' = 'not_found');
select pg_temp.ok('a phone name is cleaned of odd characters', not exists (select 1 from public.session_devices where label ~ '[<>]'));
select public.qr_join('XTHERSHP2345XTHERSHP', pg_temp.k('L'), '<script>alert(1)</script>');
select pg_temp.ok('a phone name with code in it is stored as plain letters', exists (select 1 from public.session_devices where label = 'scriptalert(1)/script'));

-- Locked down
select pg_temp.ok('MUST REFUSE: anon cannot call join directly', pg_temp.as_anon('select public.qr_join(''SESSTEST2345SESSTEST'', ''' || pg_temp.k('A') || ''', ''x'')') like '%permission denied%');
select pg_temp.ok('MUST REFUSE: a signed-in user cannot call join directly (server only)', pg_temp.q(1, 'select public.qr_join(''SESSTEST2345SESSTEST'', ''' || pg_temp.k('A') || ''', ''x'')')::text like '%permission denied%');
select pg_temp.ok('MUST REFUSE: a signed-in user cannot place an order directly', pg_temp.q(1, 'select public.qr_place(''SESSTEST2345SESSTEST'', ''[]''::jsonb, 100, '''', ''idemidem'', ''' || pg_temp.k('A') || ''', null)')::text like '%permission denied%');
select pg_temp.ok('MUST REFUSE: nobody reads sessions or phones directly', pg_temp.q(1, 'select to_jsonb(count(*)) from public.session_devices')::text like '%permission denied%'
  and pg_temp.q(1, 'select to_jsonb(count(*)) from public.table_sessions')::text like '%permission denied%');
select pg_temp.ok('both tables have RLS on and no policies', (select bool_and(relrowsecurity) from pg_class where relname in ('table_sessions', 'session_devices') and relnamespace = 'public'::regnamespace)
  and not exists (select 1 from pg_policies where tablename in ('table_sessions', 'session_devices')));
select n, case when ok then 'PASS' else 'FAIL' end as result, name, info from results order by n;
select count(*) filter (where ok) || ' passed, ' || count(*) filter (where not ok) || ' failed' as summary from results;

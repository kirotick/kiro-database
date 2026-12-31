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
-- Tests for 0029 + 0031 (30 Dec 2026): any number of devices, no monthly password, signed-out sessions refused.
create or replace function pg_temp.as_s(u text, sid text, q text, anon boolean default false) returns jsonb language plpgsql as $$
declare r jsonb;
begin
  perform set_config('request.jwt.claims', json_build_object('sub', u, 'role', 'authenticated', 'session_id', sid, 'is_anonymous', anon)::text, true);
  execute 'set local role authenticated';
  begin execute q into r; exception when others then execute 'reset role'; return jsonb_build_object('error', sqlerrm); end;
  execute 'reset role'; return r;
end $$;
create or replace function pg_temp.s(i int) returns text language sql as $$ select '10000000-0000-0000-0000-0000000000' || lpad(i::text, 2, '0') $$;
\set P1 '''{"owner_name":"Ravi","shop_name":"Session Cafe","mobile":"9876543210","outlet_type":"cafe"}'''
create temp table m1 as select pg_temp.as_val(pg_temp.u(1), 'select public.signup_create_shop(' || quote_literal(:P1) || ')') j;
grant select on m1 to public;
create or replace function pg_temp.c1() returns text language sql as $$ select j->>'company_id' from m1 $$;
insert into auth.users (id, email, email_confirmed_at, is_anonymous) values (pg_temp.u(6)::uuid, null, null, true);
insert into public.staff (company_id, user_id, name, role, email) values (pg_temp.c1()::uuid, pg_temp.u(5)::uuid, 'Cash', 'cashier', 'cash5@t.in');
insert into public.staff (company_id, user_id, name, role, email) values (pg_temp.c1()::uuid, pg_temp.u(6)::uuid, 'Tab', 'waiter', 'tab6@t.in');
insert into auth.sessions (id, user_id) select pg_temp.s(i)::uuid, pg_temp.u(1)::uuid from generate_series(1, 9) i;
create or replace function pg_temp.claim(u int, s int, dev text, rep int default null) returns jsonb language sql as $$
  select pg_temp.as_s(pg_temp.u(u), pg_temp.s(s), format('select public.session_claim(%L::uuid, %L, %L, %s)', pg_temp.c1(), dev, 'Device ' || dev,
    case when rep is null then 'null' else quote_literal(pg_temp.s(rep)) || '::uuid' end)) $$;
create or replace function pg_temp.role(u int, s int) returns jsonb language sql as $$
  select pg_temp.as_s(pg_temp.u(u), pg_temp.s(s), format('select coalesce(to_jsonb(public.my_role_in(%L::uuid)), ''null''::jsonb)', pg_temp.c1())) $$;
create or replace function pg_temp.state(u int, s int) returns jsonb language sql as $$ select pg_temp.as_s(pg_temp.u(u), pg_temp.s(s), 'select public.session_state()') $$;

-- These checks are for the no-limit rules of 0031; the role limits of 0033 have their own tests (A6), so they are
-- switched off here (in this test database only).
delete from public.kiro_device_limits;
select pg_temp.ok('a shop was made', pg_temp.c1() is not null);
-- owner: 3 devices
select pg_temp.ok('owner device 1 signs in', pg_temp.claim(1, 1, 'dev-owner-1')->>'ok' = 'true', pg_temp.claim(1, 1, 'dev-owner-1')::text);
select pg_temp.ok('owner device 1 works (role owner)', pg_temp.role(1, 1) = '"owner"', pg_temp.role(1, 1)::text);
select pg_temp.ok('owner device 2 signs in', pg_temp.claim(1, 2, 'dev-owner-2')->>'ok' = 'true');
select pg_temp.ok('owner device 3 signs in', pg_temp.claim(1, 3, 'dev-owner-3')->>'ok' = 'true');
select pg_temp.ok('claiming again on the same session is fine (no double count)', pg_temp.claim(1, 3, 'dev-owner-3')->>'ok' = 'true');
create temp table four as select pg_temp.claim(1, 4, 'dev-owner-4') j; grant select on four to public;
select pg_temp.ok('owner 4th device: logs in, no limit (0031)', (select j->>'ok' = 'true' from four), (select j::text from four));
select pg_temp.ok('the 4th device is recorded', (select count(*) from public.kiro_sessions where session_id = pg_temp.s(4)::uuid) = 1);
select pg_temp.ok('picking a session that is not yours signs nothing out', pg_temp.claim(1, 4, 'dev-owner-4', 9)->>'ok' = 'true' and pg_temp.role(1, 1) = '"owner"');
select pg_temp.ok('an older app that picks device 1: device 1 is signed out', pg_temp.claim(1, 4, 'dev-owner-4', 1)->>'ok' = 'true');
select pg_temp.ok('MUST REFUSE: device 1 no longer works', pg_temp.role(1, 1) = 'null', pg_temp.role(1, 1)::text);
select pg_temp.ok('device 1 is told why', pg_temp.state(1, 1)->>'reason' = 'removed_by_owner', pg_temp.state(1, 1)::text);
select pg_temp.ok('device 1 can get no new token (removed from Auth)', not exists (select 1 from auth.sessions where id = pg_temp.s(1)::uuid));
select pg_temp.ok('MUST REFUSE: a signed-out session cannot claim again', pg_temp.claim(1, 1, 'dev-owner-1')->>'ok' = 'false');
select pg_temp.ok('the same device signing in again replaces its old sign-in', pg_temp.claim(1, 5, 'dev-owner-2')->>'ok' = 'true'
  and pg_temp.state(1, 2)->>'reason' = 'signed_in_again' and pg_temp.role(1, 5) = '"owner"');
select pg_temp.ok('the same device is never counted twice', (select count(*) from public.kiro_sessions where user_id = pg_temp.u(1)::uuid and ended_at is null and device_id = 'dev-owner-2') = 1);
-- owner every 30 days
update public.kiro_sessions set signed_in_at = now() - interval '31 days' where session_id = pg_temp.s(3)::uuid;
select pg_temp.ok('owner log-in older than 30 days still works (no monthly password, 0031)', pg_temp.role(1, 3) = '"owner"');
select pg_temp.ok('and the device is told all is well', pg_temp.state(1, 3)->>'ok' = 'true');
select pg_temp.ok('a 5th owner device logs in too', pg_temp.claim(1, 6, 'dev-owner-6')->>'ok' = 'true', pg_temp.claim(1, 6, 'dev-owner-6')::text);
-- staff: 1 device
select pg_temp.ok('staff signs in on phone A', pg_temp.claim(5, 7, 'dev-staff-a')->>'ok' = 'true');
select pg_temp.ok('staff works on phone A (role cashier)', pg_temp.role(5, 7) = '"cashier"');
select pg_temp.ok('staff signs in on phone B', pg_temp.claim(5, 8, 'dev-staff-b')->>'ok' = 'true');
select pg_temp.ok('staff on 2 phones: phone A still works (0031)', pg_temp.role(5, 7) = '"cashier"');
select pg_temp.ok('phone A is told all is well', pg_temp.state(5, 7)->>'ok' = 'true');
select pg_temp.ok('phone B works', pg_temp.role(5, 8) = '"cashier"');
update public.kiro_sessions set signed_in_at = now() - interval '90 days' where session_id = pg_temp.s(8)::uuid;
select pg_temp.ok('staff has no 30-day limit', pg_temp.role(5, 8) = '"cashier"');
-- log out
select pg_temp.ok('log out ends this device', pg_temp.as_s(pg_temp.u(5), pg_temp.s(8), 'select public.session_sign_out()')->>'ok' = 'true' and pg_temp.role(5, 8) = 'null');
-- QR-joined device (anonymous): not limited
select pg_temp.ok('QR device (anonymous) still works without a claim', pg_temp.as_s(pg_temp.u(6), pg_temp.s(9), format('select to_jsonb(public.my_role_in(%L::uuid))', pg_temp.c1()), true) = '"waiter"');
-- refusals
select pg_temp.ok('MUST REFUSE: someone from another shop cannot claim', pg_temp.claim(3, 9, 'dev-other-1')->>'error' like '%not_allowed%');
select pg_temp.ok('MUST REFUSE: a bad device id', pg_temp.claim(1, 9, 'x<y>')->>'error' like '%invalid_input%');
select pg_temp.ok('MUST REFUSE: no session id in the sign-in', pg_temp.as_s(pg_temp.u(1), null, format('select public.session_claim(%L::uuid, %L, %L)', pg_temp.c1(), 'dev-owner-9', 'x'))->>'error' like '%no_session%');
select pg_temp.ok('MUST REFUSE: not signed in (anon)', pg_temp.as_anon(format('select public.session_claim(%L::uuid, %L, %L)', pg_temp.c1(), 'dev-anon-1', 'x')) like '%permission denied%');
select pg_temp.ok('MUST REFUSE: nobody reads the sessions table directly', pg_temp.as_s(pg_temp.u(1), pg_temp.s(4), 'select to_jsonb(count(*)) from public.kiro_sessions')->>'error' like '%permission denied%');
select pg_temp.ok('MUST REFUSE: ending sessions is not callable', pg_temp.as_s(pg_temp.u(1), pg_temp.s(4), 'select to_jsonb(public.kiro_end_sessions(array[]::uuid[], ''signed_out'', null))')->>'error' like '%permission denied%');
select pg_temp.ok('the activity log records each device signed out', (select count(*) from public.audit_log where action = 'Device signed out' and company_id = pg_temp.c1()::uuid) >= 3);
-- changeover ends: an unclaimed sign-in is refused
select pg_temp.ok('before the changeover ends, an unclaimed sign-in works', pg_temp.role(1, 9) = '"owner"');
update public.kiro_session_rule set strict_from = now() - interval '1 minute';
select pg_temp.ok('MUST REFUSE: after the changeover, an unclaimed sign-in', pg_temp.role(1, 9) = 'null');
select pg_temp.ok('and it is told to claim (the app signs in again)', pg_temp.state(1, 9)->>'reason' = 'claim');
select pg_temp.ok('a claimed device still works after the changeover', pg_temp.role(1, 4) = '"owner"');
select pg_temp.ok('the shop sync still works for a claimed owner device', pg_temp.as_s(pg_temp.u(1), pg_temp.s(4), format('select public.pos_pull(%L::uuid, null, 5)', pg_temp.c1())) ? 'rows');
select pg_temp.ok('MUST REFUSE: the shop sync for a signed-out device', pg_temp.as_s(pg_temp.u(1), pg_temp.s(1), format('select public.pos_pull(%L::uuid, null, 5)', pg_temp.c1()))->>'error' like '%not_allowed%');
select pg_temp.ok('MUST REFUSE: the live channel for a signed-out device', pg_temp.as_s(pg_temp.u(1), pg_temp.s(1), format('select to_jsonb(public.kiro_topic_ok(%L))', 'kiro-shop:' || pg_temp.c1())) = 'false');
select n, case when ok then 'PASS' else 'FAIL' end as result, name, info from results order by n;
select count(*) filter (where ok) || ' passed, ' || count(*) filter (where not ok) || ' failed' as summary from results;

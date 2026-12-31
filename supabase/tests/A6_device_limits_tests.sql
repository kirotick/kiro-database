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
-- Tests for 0033 (31 Dec 2026): owner, manager and cashier on at most 3 devices; a 4th is refused; other roles have no
-- limit; a log-in unused for 30 days frees its place; the same device never counts twice; log out frees a place.
create or replace function pg_temp.as_s(u text, sid text, q text, anon boolean default false) returns jsonb language plpgsql as $$
declare r jsonb;
begin
  perform set_config('request.jwt.claims', json_build_object('sub', u, 'role', 'authenticated', 'session_id', sid, 'is_anonymous', anon)::text, true);
  execute 'set local role authenticated';
  begin execute q into r; exception when others then execute 'reset role'; return jsonb_build_object('error', sqlerrm); end;
  execute 'reset role'; return r;
end $$;
create or replace function pg_temp.s(i int) returns text language sql as $$ select '20000000-0000-0000-0000-0000000000' || lpad(i::text, 2, '0') $$;
\set P1 '''{"owner_name":"Lim","shop_name":"Limit Cafe","mobile":"9876543210","outlet_type":"cafe"}'''
create temp table m1 as select pg_temp.as_val(pg_temp.u(1), 'select public.signup_create_shop(' || quote_literal(:P1) || ')') j;
grant select on m1 to public;
create or replace function pg_temp.c1() returns text language sql as $$ select j->>'company_id' from m1 $$;
insert into auth.users (id, email, email_confirmed_at) select pg_temp.u(i)::uuid, 'lim' || i || '@t.in', now() from generate_series(5, 7) i on conflict (id) do nothing;
insert into public.staff (company_id, user_id, name, role, email) values (pg_temp.c1()::uuid, pg_temp.u(5)::uuid, 'Cash', 'cashier', 'cash5@t.in');
insert into public.staff (company_id, user_id, name, role, email) values (pg_temp.c1()::uuid, pg_temp.u(6)::uuid, 'Kit', 'kitchen', 'kit6@t.in');
insert into public.staff (company_id, user_id, name, role, email) values (pg_temp.c1()::uuid, pg_temp.u(7)::uuid, 'Man', 'manager', 'man7@t.in');
insert into auth.sessions (id, user_id) select pg_temp.s(i)::uuid, pg_temp.u(1)::uuid from generate_series(1, 9) i;
insert into auth.sessions (id, user_id) select pg_temp.s(i)::uuid, pg_temp.u(5)::uuid from generate_series(20, 24) i;
insert into auth.sessions (id, user_id) select pg_temp.s(i)::uuid, pg_temp.u(6)::uuid from generate_series(30, 35) i;
insert into auth.sessions (id, user_id) select pg_temp.s(i)::uuid, pg_temp.u(7)::uuid from generate_series(40, 44) i;
create or replace function pg_temp.claim(u int, s int, dev text) returns jsonb language sql as $$
  select pg_temp.as_s(pg_temp.u(u), pg_temp.s(s), format('select public.session_claim(%L::uuid, %L, %L, null)', pg_temp.c1(), dev, 'Device ' || dev)) $$;
create or replace function pg_temp.role(u int, s int) returns jsonb language sql as $$
  select pg_temp.as_s(pg_temp.u(u), pg_temp.s(s), format('select coalesce(to_jsonb(public.my_role_in(%L::uuid)), ''null''::jsonb)', pg_temp.c1())) $$;
update public.kiro_session_rule set strict_from = now() - interval '1 minute';   -- strict: an unclaimed log-in is refused

select pg_temp.ok('a shop was made', pg_temp.c1() is not null);
select pg_temp.ok('limits: owner, manager and cashier at 3', (select string_agg(role || '=' || max_devices, ',' order by role) from public.kiro_device_limits) = 'cashier=3,manager=3,owner=3');
-- owner
select pg_temp.ok('owner device 1 logs in', pg_temp.claim(1, 1, 'dev-own-1')->>'ok' = 'true');
select pg_temp.ok('owner device 2 logs in', pg_temp.claim(1, 2, 'dev-own-2')->>'ok' = 'true');
select pg_temp.ok('owner device 3 logs in', pg_temp.claim(1, 3, 'dev-own-3')->>'ok' = 'true');
select pg_temp.ok('the app is told the limit', (pg_temp.claim(1, 3, 'dev-own-3')->>'limit')::int = 3);
create temp table r4 as select pg_temp.claim(1, 4, 'dev-own-4') j; grant select on r4 to public;
select pg_temp.ok('MUST REFUSE: owner 4th device', (select j->>'ok' = 'false' and j->>'reason' = 'too_many' from r4), (select j::text from r4));
select pg_temp.ok('the refusal names the 3 devices in use', (select jsonb_array_length(j->'devices') = 3 and j->'devices'->0 ? 'device_name' from r4), (select j::text from r4));
select pg_temp.ok('MUST REFUSE: the 4th device cannot use the shop', pg_temp.role(1, 4) = 'null', pg_temp.role(1, 4)::text);
select pg_temp.ok('the refused log-in is removed from Auth (no new tokens)', not exists (select 1 from auth.sessions where id = pg_temp.s(4)::uuid));
select pg_temp.ok('the 3 devices keep working', pg_temp.role(1, 1) = '"owner"' and pg_temp.role(1, 2) = '"owner"' and pg_temp.role(1, 3) = '"owner"');
select pg_temp.ok('the activity log records the refusal', exists (select 1 from public.audit_log where action = 'Device refused' and company_id = pg_temp.c1()::uuid));
select pg_temp.ok('a device already in can claim again (not counted twice)', pg_temp.claim(1, 2, 'dev-own-2')->>'ok' = 'true');
select pg_temp.ok('the same device logging in again replaces its old log-in (no refusal)', pg_temp.claim(1, 5, 'dev-own-3')->>'ok' = 'true' and pg_temp.role(1, 3) = 'null' and pg_temp.role(1, 5) = '"owner"');
select pg_temp.ok('log out of one device frees a place', pg_temp.as_s(pg_temp.u(1), pg_temp.s(1), 'select public.session_sign_out()')->>'ok' = 'true'
  and pg_temp.claim(1, 6, 'dev-own-6')->>'ok' = 'true');
select pg_temp.ok('MUST REFUSE: then a new 4th device again', pg_temp.claim(1, 7, 'dev-own-7')->>'reason' = 'too_many');
update public.kiro_sessions set last_seen_at = now() - interval '31 days' where session_id = pg_temp.s(2)::uuid;
select pg_temp.ok('a device unused for 30 days frees its place (lost phone)', pg_temp.claim(1, 8, 'dev-own-8')->>'ok' = 'true');
select pg_temp.ok('the unused device is logged out and told why', pg_temp.role(1, 2) = 'null'
  and (select ended_reason from public.kiro_sessions where session_id = pg_temp.s(2)::uuid) = 'idle');
update public.kiro_sessions set last_seen_at = now() - interval '29 days' where session_id = pg_temp.s(5)::uuid;
select pg_temp.ok('MUST REFUSE: 29 days unused still counts (4th refused)', pg_temp.claim(1, 9, 'dev-own-9')->>'reason' = 'too_many');
-- cashier and manager
select pg_temp.ok('cashier on 3 devices', pg_temp.claim(5, 20, 'dev-cash-1')->>'ok' = 'true' and pg_temp.claim(5, 21, 'dev-cash-2')->>'ok' = 'true' and pg_temp.claim(5, 22, 'dev-cash-3')->>'ok' = 'true');
select pg_temp.ok('MUST REFUSE: cashier 4th device', pg_temp.claim(5, 23, 'dev-cash-4')->>'reason' = 'too_many');
select pg_temp.ok('MUST REFUSE: refused cashier device cannot bill', pg_temp.role(5, 23) = 'null');
select pg_temp.ok('manager on 3 devices', pg_temp.claim(7, 40, 'dev-man-1')->>'ok' = 'true' and pg_temp.claim(7, 41, 'dev-man-2')->>'ok' = 'true' and pg_temp.claim(7, 42, 'dev-man-3')->>'ok' = 'true');
select pg_temp.ok('MUST REFUSE: manager 4th device', pg_temp.claim(7, 43, 'dev-man-4')->>'reason' = 'too_many');
select pg_temp.ok('each person has their own 3 (owner full does not block the cashier)', pg_temp.role(5, 20) = '"cashier"' and pg_temp.role(7, 40) = '"manager"');
-- kitchen: no limit
select pg_temp.ok('kitchen login on 5 kitchen screens: all log in', (select bool_and(pg_temp.claim(6, i, 'dev-kit-' || i)->>'ok' = 'true') from generate_series(30, 34) i));
select pg_temp.ok('kitchen screens all work', (select bool_and(pg_temp.role(6, i) = '"kitchen"') from generate_series(30, 34) i));
select pg_temp.ok('the app is told kitchen is not limited', pg_temp.claim(6, 30, 'dev-kit-30')->>'limited' = 'false');
-- refusals that must stay
select pg_temp.ok('MUST REFUSE: nobody reads the limits table directly', pg_temp.as_s(pg_temp.u(1), pg_temp.s(6), 'select to_jsonb(count(*)) from public.kiro_device_limits')->>'error' like '%permission denied%');
select pg_temp.ok('MUST REFUSE: nobody changes the limits from the app', pg_temp.as_s(pg_temp.u(1), pg_temp.s(6), 'update public.kiro_device_limits set max_devices = 50 returning to_jsonb(1)')->>'error' like '%permission denied%');
select pg_temp.ok('MUST REFUSE: not logged in (anon) cannot claim', pg_temp.as_anon(format('select public.session_claim(%L::uuid, %L, %L)', pg_temp.c1(), 'dev-anon-1', 'x')) like '%permission denied%');
select n, case when ok then 'PASS' else 'FAIL' end as result, name, info from results order by n;
select count(*) filter (where ok) || ' passed, ' || count(*) filter (where not ok) || ' failed' as summary from results;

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
-- Tests for 0032: Sales role, delete test/demo shops, KIRO team attendance.
create or replace function pg_temp.as_team(u text, q text) returns jsonb language plpgsql as $$
declare r jsonb;
begin
  perform set_config('request.jwt.claims', json_build_object('sub', u, 'aal', 'aal2', 'role', 'authenticated')::text, true);
  execute 'set local role authenticated';
  begin execute q into r; exception when others then execute 'reset role'; return jsonb_build_object('error', sqlerrm); end;
  execute 'reset role'; return r;
end $$;
create or replace function pg_temp.t(i int) returns text language sql as $$ select '00000000-0000-0000-0000-00000000a5' || lpad(i::text, 2, '0') $$;
insert into auth.users (id, email, email_confirmed_at) select pg_temp.t(i)::uuid, 't' || i || '@kiro.in', now() from generate_series(1, 5) i on conflict do nothing;
insert into public.platform_admins (user_id, role, name) values (pg_temp.t(1)::uuid, 'founder', 'Founder'), (pg_temp.t(2)::uuid, 'ceo', 'CEO'), (pg_temp.t(3)::uuid, 'team', 'Teja') on conflict (user_id) do update set role = excluded.role;
do $$ begin begin insert into public.platform_admins (user_id, role, name) values ('00000000-0000-0000-0000-00000000a505', 'boss', 'X'); insert into results(name, ok) values ('MUST REFUSE: an unknown portal role', false); exception when check_violation then insert into results(name, ok) values ('MUST REFUSE: an unknown portal role', true); end; end $$;
insert into public.platform_admins (user_id, role, name) values (pg_temp.t(4)::uuid, 'sales', 'Sana') on conflict (user_id) do update set role = excluded.role;
select pg_temp.ok('Sales is stored', (select role from public.platform_admins where user_id = pg_temp.t(4)::uuid) = 'sales');
select pg_temp.ok('Sales sees the overview', pg_temp.as_team(pg_temp.t(4), 'select to_jsonb(public.admin_overview())') ->> 'error' is null, pg_temp.as_team(pg_temp.t(4), 'select to_jsonb(public.admin_overview())')::text);
select pg_temp.ok('Sales sees the demos', pg_temp.as_team(pg_temp.t(4), 'select to_jsonb(public.admin_demos())') ->> 'error' is null);
select pg_temp.ok('MUST REFUSE: Sales cannot set a discount', pg_temp.as_team(pg_temp.t(4), $q$select to_jsonb(public.admin_offers())$q$) ->> 'error' like '%(sales) cannot%');
select pg_temp.ok('MUST REFUSE: Sales cannot see the team list', pg_temp.as_team(pg_temp.t(4), $q$select to_jsonb(count(*)) from public.admin_team()$q$) ->> 'error' like '%cannot%');
select pg_temp.ok('MUST REFUSE: Sales cannot delete a shop', pg_temp.as_team(pg_temp.t(4), format('select public.admin_delete_shop(%L::uuid, %L, %L)', gen_random_uuid(), 'x', 'test'))->>'error' like '%cannot%');
-- shops to delete
\set P1 '''{"owner_name":"Ravi","shop_name":"Test Cafe","mobile":"9876543210","outlet_type":"cafe"}'''
create temp table m1 as select pg_temp.as_val(pg_temp.u(1), 'select public.signup_create_shop(' || quote_literal(:P1) || ')') j; grant select on m1 to public;
create or replace function pg_temp.c1() returns uuid language sql as $$ select (j->>'company_id')::uuid from m1 $$;
create or replace function pg_temp.no1() returns text language sql as $$ select shop_no from public.companies where id = pg_temp.c1() $$;
select pg_temp.ok('MUST REFUSE: the CEO cannot delete shops (founder only)', pg_temp.as_team(pg_temp.t(2), format('select public.admin_delete_shop(%L::uuid, %L, %L)', pg_temp.c1(), pg_temp.no1(), 'test shop'))->>'error' like '%(ceo) cannot%');
select pg_temp.ok('MUST REFUSE: wrong shop number typed', pg_temp.as_team(pg_temp.t(1), format('select public.admin_delete_shop(%L::uuid, %L, %L)', pg_temp.c1(), 'KR-IN-99999', 'test shop'))->>'error' like '%type the shop number%');
select pg_temp.ok('MUST REFUSE: no reason', pg_temp.as_team(pg_temp.t(1), format('select public.admin_delete_shop(%L::uuid, %L, %L)', pg_temp.c1(), pg_temp.no1(), ''))->>'error' like '%reason%');
update public.subscriptions set status = 'active' where company_id = pg_temp.c1();
create temp table d1 as select pg_temp.as_team(pg_temp.t(1), format('select public.admin_delete_shop(%L::uuid, %L, %L)', pg_temp.c1(), lower(pg_temp.no1()), 'old test shop')) j; grant select on d1 to public;
select pg_temp.ok('a paid shop asks for a second confirmation, nothing deleted', (select j->>'reason' = 'paid' from d1) and exists (select 1 from public.companies where id = pg_temp.c1()), (select j::text from d1));
create temp table d2 as select pg_temp.as_team(pg_temp.t(1), format('select public.admin_delete_shop(%L::uuid, %L, %L, true)', pg_temp.c1(), pg_temp.no1(), 'old test shop')) j; grant select on d2 to public;
select pg_temp.ok('second confirmation: the shop and its data are gone', (select j->>'ok' = 'true' from d2) and not exists (select 1 from public.companies where id = pg_temp.c1()), (select j::text from d2));
select pg_temp.ok('its owner login is removed too', not exists (select 1 from auth.users where id = pg_temp.u(1)::uuid));
select pg_temp.ok('KIRO team logins are never removed', (select count(*) from auth.users where id in (pg_temp.t(1)::uuid, pg_temp.t(2)::uuid)) = 2);
select pg_temp.ok('the delete is in the portal log with the reason', exists (select 1 from public.platform_admin_audit where action = 'shop deleted' and detail like 'old test shop%(had paid)%'));
-- attendance
select pg_temp.ok('MUST REFUSE: a shop owner (not KIRO team) cannot check in', pg_temp.as_val(pg_temp.u(3), 'select public.team_check_in()')::text like '%KIRO team only%');
create temp table a1 as select pg_temp.as_team(pg_temp.t(4), 'select public.team_check_in(''Field visit'')') j; grant select on a1 to public;
select pg_temp.ok('Sales checks in', (select j->>'in_at' is not null and j->>'out_at' is null from a1), (select j::text from a1));
select pg_temp.ok('checking in twice keeps the first time', pg_temp.as_team(pg_temp.t(4), 'select public.team_check_in()')->>'in_at' = (select j->>'in_at' from a1));
select pg_temp.ok('MUST REFUSE: check out without checking in', pg_temp.as_team(pg_temp.t(3), 'select public.team_check_out()')->>'error' like '%check in first%');
select pg_temp.ok('Sales checks out', pg_temp.as_team(pg_temp.t(4), 'select public.team_check_out()')->>'out_at' is not null);
select pg_temp.ok('Sales sees their own days', jsonb_array_length(pg_temp.as_team(pg_temp.t(4), 'select public.team_my_attendance(31)')->'days') = 1);
select pg_temp.ok('MUST REFUSE: Sales cannot see everyone', pg_temp.as_team(pg_temp.t(4), format('select public.admin_team_attendance(%L::date, %L::date)', current_date - 7, current_date))->>'error' like '%cannot%');
create temp table all1 as select pg_temp.as_team(pg_temp.t(2), format('select public.admin_team_attendance(%L::date, %L::date)', current_date - 7, current_date + 1)) j; grant select on all1 to public;
select pg_temp.ok('the CEO sees everyone (5 people) with their days', (select jsonb_array_length(j->'people') >= 4 from all1), (select left(j::text, 300) from all1));
select pg_temp.ok('MUST REFUSE: a range over 92 days', pg_temp.as_team(pg_temp.t(1), format('select public.admin_team_attendance(%L::date, %L::date)', current_date - 100, current_date))->>'error' like '%92 days%');
select pg_temp.ok('founder corrects a day (on leave) with a reason', pg_temp.as_team(pg_temp.t(1), format('select public.admin_team_attendance_fix(%L::uuid, %L::date, ''leave'', null, null, ''Sick, informed by phone'')', pg_temp.t(3), current_date - 1))->>'status' = 'leave');
select pg_temp.ok('MUST REFUSE: a correction without a reason', pg_temp.as_team(pg_temp.t(1), format('select public.admin_team_attendance_fix(%L::uuid, %L::date, ''absent'', null, null, '''')', pg_temp.t(3), current_date - 2))->>'error' like '%reason%');
select pg_temp.ok('MUST REFUSE: a future day', pg_temp.as_team(pg_temp.t(1), format('select public.admin_team_attendance_fix(%L::uuid, %L::date, ''absent'', null, null, ''x y z'')', pg_temp.t(3), current_date + 5))->>'error' like '%up to today%');
select pg_temp.ok('MUST REFUSE: out before in', pg_temp.as_team(pg_temp.t(1), format('select public.admin_team_attendance_fix(%L::uuid, %L::date, ''present'', %L::timestamptz, %L::timestamptz, ''fix'')', pg_temp.t(3), current_date - 3, now() - interval '3 days', now() - interval '4 days'))->>'error' like '%before%');
select pg_temp.ok('late: an in time after start + 10 min is marked late', pg_temp.as_team(pg_temp.t(1), format('select public.admin_team_attendance_fix(%L::uuid, %L::date, ''present'', %L::timestamptz, null, ''forgot to check in'')', pg_temp.t(3), current_date - 3, ((current_date - 3)::text || ' 11:30:00+05:30')))->>'late' = 'true');
select pg_temp.ok('the correction is logged', exists (select 1 from public.platform_admin_audit where action = 'team attendance corrected'));
select pg_temp.ok('founder sets the start time', pg_temp.as_team(pg_temp.t(1), 'select public.admin_team_set_start(''09:30'')')->>'start_time' = '09:30');
select pg_temp.ok('MUST REFUSE: nobody reads attendance directly', pg_temp.as_team(pg_temp.t(1), 'select to_jsonb(count(*)) from public.kiro_team_attendance')->>'error' like '%permission denied%');
select n, case when ok then 'PASS' else 'FAIL' end as result, name, info from results order by n;
select count(*) filter (where ok) || ' passed, ' || count(*) filter (where not ok) || ' failed' as summary from results;

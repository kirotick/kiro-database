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
-- Tests for 0034 (31 Dec 2026): the founder's switch for Razorpay payments to KIRO.
create or replace function pg_temp.as_team(u text, q text, aal text default 'aal2') returns jsonb language plpgsql as $$
declare r jsonb;
begin
  perform set_config('request.jwt.claims', json_build_object('sub', u, 'aal', aal, 'role', 'authenticated')::text, true);
  execute 'set local role authenticated';
  begin execute q into r; exception when others then execute 'reset role'; return jsonb_build_object('error', sqlerrm); end;
  execute 'reset role'; return r;
end $$;
create or replace function pg_temp.t(i int) returns text language sql as $$ select '00000000-0000-0000-0000-00000000a7' || lpad(i::text, 2, '0') $$;
insert into auth.users (id, email, email_confirmed_at) select pg_temp.t(i)::uuid, 'r' || i || '@kiro.in', now() from generate_series(1, 5) i on conflict do nothing;
insert into public.platform_admins (user_id, role, name) values (pg_temp.t(1)::uuid, 'founder', 'Founder'), (pg_temp.t(2)::uuid, 'ceo', 'CEO'), (pg_temp.t(3)::uuid, 'team', 'Teja'), (pg_temp.t(4)::uuid, 'sales', 'Sana')
  on conflict (user_id) do update set role = excluded.role;

select pg_temp.ok('payments to KIRO start switched on', public.kiro_pay_open());
select pg_temp.ok('founder sees the switch', pg_temp.as_team(pg_temp.t(1), 'select public.admin_switches()')->>'razorpay_on' = 'true');
select pg_temp.ok('CEO sees the switch', pg_temp.as_team(pg_temp.t(2), 'select public.admin_switches()')->>'razorpay_on' = 'true');
select pg_temp.ok('MUST REFUSE: team cannot see it', pg_temp.as_team(pg_temp.t(3), 'select public.admin_switches()')->>'error' like '%not_allowed%');
select pg_temp.ok('MUST REFUSE: off without a reason', pg_temp.as_team(pg_temp.t(1), 'select public.admin_set_razorpay(false, '''')')->>'error' like '%say why%');
select pg_temp.ok('MUST REFUSE: the CEO cannot switch it', pg_temp.as_team(pg_temp.t(2), 'select public.admin_set_razorpay(false, ''testing'')')->>'error' like '%not_allowed%');
select pg_temp.ok('MUST REFUSE: sales cannot switch it', pg_temp.as_team(pg_temp.t(4), 'select public.admin_set_razorpay(false, ''testing'')')->>'error' like '%not_allowed%');
select pg_temp.ok('MUST REFUSE: founder without two-step sign-in', pg_temp.as_team(pg_temp.t(1), 'select public.admin_set_razorpay(false, ''testing'')', 'aal1')->>'error' like '%not_allowed%');
select pg_temp.ok('MUST REFUSE: a shop owner (not on the KIRO team)', pg_temp.as_team(pg_temp.t(5), 'select public.admin_set_razorpay(false, ''testing'')')->>'error' like '%not_allowed%');
select pg_temp.ok('still on after the refusals', public.kiro_pay_open());
select pg_temp.ok('founder turns it off with a reason', pg_temp.as_team(pg_temp.t(1), 'select public.admin_set_razorpay(false, ''Razorpay account under review'')')->>'razorpay_on' = 'false');
select pg_temp.ok('payments to KIRO are now off', not public.kiro_pay_open());
select pg_temp.ok('the portal shows off, when and why', (select j->>'razorpay_on' = 'false' and j->>'reason' = 'Razorpay account under review' and j->>'changed_at' is not null from (select pg_temp.as_team(pg_temp.t(1), 'select public.admin_switches()') j) x));
select pg_temp.ok('the change is in the portal activity log', exists (select 1 from public.platform_admin_audit where action = 'Razorpay payments off' and detail = 'Razorpay account under review' and actor = pg_temp.t(1)::uuid));
select pg_temp.ok('founder turns it back on (no reason needed)', pg_temp.as_team(pg_temp.t(1), 'select public.admin_set_razorpay(true, null)')->>'razorpay_on' = 'true');
select pg_temp.ok('payments to KIRO are on again', public.kiro_pay_open());
select pg_temp.ok('turning on is logged too', exists (select 1 from public.platform_admin_audit where action = 'Razorpay payments on'));
select pg_temp.ok('MUST REFUSE: nobody reads the switch table directly', pg_temp.as_team(pg_temp.t(1), 'select to_jsonb(count(*)) from public.kiro_switches')->>'error' like '%permission denied%');
select pg_temp.ok('MUST REFUSE: nobody changes the switch table directly', pg_temp.as_team(pg_temp.t(1), 'update public.kiro_switches set razorpay_on = false returning to_jsonb(1)')->>'error' like '%permission denied%');
select pg_temp.ok('the app may ask whether paying is open (yes or no only)', pg_temp.as_anon('select public.kiro_pay_open()') is null);
select pg_temp.ok('MUST REFUSE: anon cannot switch it', pg_temp.as_anon('select public.admin_set_razorpay(false, ''x'')') like '%permission denied%');
select n, case when ok then 'PASS' else 'FAIL' end as result, name, info from results order by n;
select count(*) filter (where ok) || ' passed, ' || count(*) filter (where not ok) || ' failed' as summary from results;

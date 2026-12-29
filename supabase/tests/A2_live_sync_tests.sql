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
-- Tests for 0028_live_sync.sql (shared header from A0): who may use a shop's live channel.
\set P1 '''{"owner_name":"Ravi","shop_name":"Live Cafe","mobile":"9876543210","outlet_type":"cafe"}'''
create temp table m1 as select pg_temp.as_val(pg_temp.u(1), 'select public.signup_create_shop(' || quote_literal(:P1) || ')') j;
grant select on m1 to public;
\set C1 '(select j->>''company_id'' from m1)'
select pg_temp.ok('a shop was made', (select j ? 'company_id' from m1));
select pg_temp.ok('the shop owner may use the shop channel', pg_temp.as_val(pg_temp.u(1), format('select to_jsonb(public.kiro_topic_ok(%L))', 'kiro-shop:' || :C1)) = 'true');
select pg_temp.ok('MUST REFUSE: someone from another shop', pg_temp.as_val(pg_temp.u(3), format('select to_jsonb(public.kiro_topic_ok(%L))', 'kiro-shop:' || :C1)) = 'false');
select pg_temp.ok('MUST REFUSE: a made-up channel name', pg_temp.as_val(pg_temp.u(1), 'select to_jsonb(public.kiro_topic_ok(''kiro-shop:everyone''))') = 'false'
  and pg_temp.as_val(pg_temp.u(1), 'select to_jsonb(public.kiro_topic_ok(''other:x''))') = 'false'
  and pg_temp.as_val(pg_temp.u(1), 'select to_jsonb(public.kiro_topic_ok(null))') = 'false');
select pg_temp.ok('MUST REFUSE: SQL tricks in the name', pg_temp.as_val(pg_temp.u(1), format('select to_jsonb(public.kiro_topic_ok(%L))', 'kiro-shop:' || :C1 || ''' or 1=1')) = 'false');
select pg_temp.ok('MUST REFUSE: not signed in (anon)', pg_temp.as_anon(format('select public.kiro_topic_ok(%L)', 'kiro-shop:' || (select j->>'company_id' from m1))) like '%permission denied%');
select n, case when ok then 'PASS' else 'FAIL' end as result, name, info from results order by n;
select count(*) filter (where ok) || ' passed, ' || count(*) filter (where not ok) || ' failed' as summary from results;

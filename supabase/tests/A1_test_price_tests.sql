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
-- Tests for 0027_test_price.sql (the shared header above is from A0).
\set P1 '''{"owner_name":"Ravi","shop_name":"Test Cafe","mobile":"9876543210","outlet_type":"cafe"}'''
\set P3 '''{"owner_name":"Asha","shop_name":"Real Cafe","mobile":"9876500000","outlet_type":"cafe"}'''
create temp table m1 as select pg_temp.as_val(pg_temp.u(1), 'select public.signup_create_shop(' || quote_literal(:P1) || ')') j;
create temp table m3 as select pg_temp.as_val(pg_temp.u(3), 'select public.signup_create_shop(' || quote_literal(:P3) || ')') j;
grant select on m1, m3 to public;
\set C1 '(select (j->>''company_id'')::uuid from m1)'
\set C3 '(select (j->>''company_id'')::uuid from m3)'
select pg_temp.ok('two test shops made', (select j ? 'company_id' from m1) and (select j ? 'company_id' from m3), (select j::text from m1));
insert into public.kiro_test_prices (company_id, base_paise, gst_paise, ends_at) values (:C1, 85, 15, now() + interval '24 hours');
select pg_temp.ok('the test shop sees Rs 1.00 (85 + 15), marked as a test', pg_temp.as_val(pg_temp.u(1), 'select public.signup_status()') @> '{"quote":{"total_paise":100,"base_paise":85,"gst_paise":15,"test":true}}');
select pg_temp.ok('any other shop sees the normal Rs 17,698.82', pg_temp.as_val(pg_temp.u(3), 'select public.signup_status()') @> '{"quote":{"total_paise":1769882}}'
  and not (pg_temp.as_val(pg_temp.u(3), 'select public.signup_status()')->'quote' ? 'test'));
create temp table pay as select public.kiro_pay_begin(pg_temp.u(1)::uuid) j;
select pg_temp.ok('what is charged is what is shown: Rs 1.00', (select j @> '{"amount_paise":100,"base_paise":85,"gst_paise":15}' from pay), (select j::text from pay));
select pg_temp.ok('the other shop is charged the normal price', public.kiro_pay_begin(pg_temp.u(3)::uuid) @> '{"amount_paise":1769882}');
select public.kiro_pay_set_link((select (j->>'id')::uuid from pay), 'plink_Test1Rupee', 'https://rzp.io/i/one');
select pg_temp.ok('MUST REFUSE: 1 paisa short is still the wrong amount', public.kiro_pay_mark_paid((select (j->>'id')::uuid from pay), 'pay_Test0000001', 99, 'upi') @> '{"ok":false}');
create temp table pay2 as select public.kiro_pay_begin(pg_temp.u(1)::uuid) j;
create temp table mp as select public.kiro_pay_mark_paid((select (j->>'id')::uuid from pay2), 'pay_Test0000002', 100, 'upi') r;
select pg_temp.ok('Rs 1.00 paid: the test shop opens', (select r @> '{"ok":true}' from mp) and public.company_active(:C1), (select r::text from mp));
select pg_temp.ok('the other shop is still closed', not public.company_active(:C3));
update public.kiro_test_prices set ends_at = now() - interval '1 minute' where company_id = :C1;
select pg_temp.ok('after 24 hours the test shop sees the normal price again', pg_temp.as_val(pg_temp.u(1), 'select public.signup_status()') @> '{"quote":{"total_paise":1769882}}');
select pg_temp.ok('MUST REFUSE: the app cannot read or set test prices', pg_temp.as_val(pg_temp.u(1), 'select count(*)::text::jsonb from public.kiro_test_prices') ->> 'error' like '%permission denied%'
  and pg_temp.as_val(pg_temp.u(1), 'insert into public.kiro_test_prices values (gen_random_uuid(), 1, 0, now()) returning 1') ->> 'error' like '%permission denied%'
  and pg_temp.as_val(pg_temp.u(1), 'select public.kiro_quote_for(gen_random_uuid())') ->> 'error' like '%permission denied%');
select pg_temp.ok('MUST REFUSE: anon cannot read test prices', pg_temp.as_anon('select * from public.kiro_test_prices') like '%permission denied%');
select n, case when ok then 'PASS' else 'FAIL' end as result, name, info from results order by n;
select count(*) filter (where ok) || ' passed, ' || count(*) filter (where not ok) || ' failed' as summary from results;

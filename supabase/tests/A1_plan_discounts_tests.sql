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
-- Tests for 0027_plan_discounts.sql (shared header from A0).
\set P1 '''{"owner_name":"Ravi","shop_name":"Test Cafe","mobile":"9876543210","outlet_type":"cafe"}'''
\set P3 '''{"owner_name":"Asha","shop_name":"Real Cafe","mobile":"9876500000","outlet_type":"cafe"}'''
create temp table m1 as select pg_temp.as_val(pg_temp.u(1), 'select public.signup_create_shop(' || quote_literal(:P1) || ')') j;
create temp table m3 as select pg_temp.as_val(pg_temp.u(3), 'select public.signup_create_shop(' || quote_literal(:P3) || ')') j;
grant select on m1, m3 to public;
\set C1 '(select (j->>''company_id'')::uuid from m1)'
\set C3 '(select (j->>''company_id'')::uuid from m3)'
-- a founder, a CEO and a CMO in the portal (two-step sign-in)
insert into auth.users (id, email, email_confirmed_at) values ('00000000-0000-0000-0000-0000000089a1','f@kiro.in',now()),('00000000-0000-0000-0000-0000000089b1','c@kiro.in',now()),('00000000-0000-0000-0000-0000000089d1','m@kiro.in',now()) on conflict do nothing;
create or replace function pg_temp.as_team(u text, q text) returns jsonb language plpgsql as $$
declare r jsonb;
begin
  perform set_config('request.jwt.claims', json_build_object('sub', u, 'aal', 'aal2', 'role', 'authenticated')::text, true);
  execute 'set local role authenticated';
  begin execute q into r; exception when others then execute 'reset role'; return jsonb_build_object('error', sqlerrm); end;
  execute 'reset role'; return r;
end $$;
insert into public.platform_admins (user_id, role, name) values ('00000000-0000-0000-0000-0000000089a1','founder','F'),('00000000-0000-0000-0000-0000000089b1','ceo','C'),('00000000-0000-0000-0000-0000000089d1','cmo','M') on conflict do nothing;
\set F '''00000000-0000-0000-0000-0000000089a1'''
\set CE '''00000000-0000-0000-0000-0000000089b1'''
\set CM '''00000000-0000-0000-0000-0000000089d1'''
create or replace function pg_temp.offer(u text, cid uuid, kind text, val bigint, days int, reason text) returns jsonb language sql as $$
  select pg_temp.as_team(u, format('select public.admin_set_offer(%L)', jsonb_build_object('company_id', cid, 'kind', kind, 'value', val, 'days', days, 'reason', reason)))
$$;
select pg_temp.ok('two test shops made', (select j ? 'company_id' from m1) and (select j ? 'company_id' from m3));
select pg_temp.ok('no discount: the normal price, nothing off', pg_temp.as_val(pg_temp.u(1), 'select public.signup_status()') @> '{"quote":{"total_paise":1769882,"discount_paise":0,"list_paise":1499900}}');
-- who can give discounts
select pg_temp.ok('MUST REFUSE: a CMO cannot give a discount', pg_temp.offer(:CM, :C1, 'percent', 20, 30, 'x') ->> 'error' like 'not_allowed%');
select pg_temp.ok('MUST REFUSE: a shop owner cannot give themselves a discount', pg_temp.as_val(pg_temp.u(1), format('select public.admin_set_offer(%L)', jsonb_build_object('company_id', :C1, 'kind', 'price', 'value', 1, 'days', 1, 'reason', 'x'))) ->> 'error' like 'not_allowed%');
select pg_temp.ok('MUST REFUSE: anon', pg_temp.as_anon('select public.admin_set_offer(''{}'')') like '%permission denied%');
select pg_temp.ok('MUST REFUSE: 100% off', pg_temp.offer(:F, :C1, 'percent', 100, 30, 'x') ->> 'error' like '%1 to 99%');
select pg_temp.ok('MUST REFUSE: no reason', pg_temp.offer(:F, :C1, 'percent', 20, 30, ' ') ->> 'error' like '%reason%');
select pg_temp.ok('MUST REFUSE: 0 days', pg_temp.offer(:F, :C1, 'percent', 20, 0, 'x') ->> 'error' like '%days%');
-- percent
select pg_temp.ok('Founder gives 20% off: 11,999.20 + GST 2,159.86 = 14,159.06', pg_temp.offer(:F, :C1, 'percent', 20, 30, 'Diwali offer') @> '{"ok":true,"quote":{"base_paise":1199920,"gst_paise":215986,"total_paise":1415906,"discount_paise":299980}}');
select pg_temp.ok('the shop sees exactly that, the normal total to cross out, and the reason', pg_temp.as_val(pg_temp.u(1), 'select public.signup_status()') @> '{"quote":{"total_paise":1415906,"list_paise":1499900,"list_total_paise":1769882,"offer":{"kind":"percent","reason":"Diwali offer"}}}');
select pg_temp.ok('the other shop still sees the normal price', pg_temp.as_val(pg_temp.u(3), 'select public.signup_status()') @> '{"quote":{"total_paise":1769882,"discount_paise":0}}');
select pg_temp.ok('the discount is in the shop log', exists (select 1 from public.audit_log where company_id = :C1 and action = 'KIRO plan discount given' and detail like '%Diwali offer%14159.06%founder%'));
-- Rs off by the CEO (replaces the first one)
select pg_temp.ok('CEO gives Rs 3,000 off: 11,999 + GST 2,159.82 = 14,158.82', pg_temp.offer(:CE, :C1, 'amount_off', 300000, 7, 'Referral') @> '{"ok":true,"quote":{"base_paise":1199900,"gst_paise":215982,"total_paise":1415882}}');
select pg_temp.ok('one discount per shop (the new one replaced the old)', (select count(*) from public.kiro_offers where company_id = :C1) = 1);
-- the payment uses the same quote
create temp table pay as select public.kiro_pay_begin(pg_temp.u(1)::uuid) j;
select pg_temp.ok('what is charged is what is shown', (select j @> '{"amount_paise":1415882,"base_paise":1199900,"gst_paise":215982}' from pay), (select j::text from pay));
-- special price: the Rs 1 test
select pg_temp.ok('special price 85 paise: Rs 1.00 total (85 + 15)', pg_temp.offer(:F, :C1, 'price', 85, 1, 'Razorpay live test') @> '{"quote":{"total_paise":100,"base_paise":85,"gst_paise":15}}');
select pg_temp.ok('MUST REFUSE: never below Rs 1 (a 1 paisa price is raised to 85 + 15)', pg_temp.offer(:F, :C1, 'price', 1, 1, 'too low') @> '{"quote":{"total_paise":100}}');
select pg_temp.ok('MUST REFUSE: Rs off bigger than the price still leaves Rs 1', pg_temp.offer(:F, :C3, 'amount_off', 1499900, 1, 'all off') @> '{"quote":{"total_paise":100}}');
select pg_temp.as_team(:F, format('select public.admin_clear_offer(%L)', :C3));
select pg_temp.ok('remove: the other shop is back to normal', pg_temp.as_val(pg_temp.u(3), 'select public.signup_status()') @> '{"quote":{"total_paise":1769882}}'
  and exists (select 1 from public.audit_log where company_id = :C3 and action = 'KIRO plan discount removed'));
select pg_temp.offer(:F, :C1, 'price', 85, 1, 'Razorpay live test');
create temp table pay2 as select public.kiro_pay_begin(pg_temp.u(1)::uuid) j;
select pg_temp.ok('Rs 1 test: the new payment is Rs 1.00 (the old link is set aside)', (select (j->>'amount_paise')::int = 100 from pay2), (select j::text from pay2));
select pg_temp.ok('MUST REFUSE: 1 paisa short is the wrong amount', public.kiro_pay_mark_paid((select (j->>'id')::uuid from pay2), 'pay_Test0000001', 99, 'upi') @> '{"ok":false}');
create temp table pay3 as select public.kiro_pay_begin(pg_temp.u(1)::uuid) j;
create temp table mp as select public.kiro_pay_mark_paid((select (j->>'id')::uuid from pay3), 'pay_Test0000002', 100, 'upi') r;
select pg_temp.ok('Rs 1.00 paid: the test shop opens', (select r @> '{"ok":true}' from mp) and public.company_active(:C1), (select r::text from mp));
-- ending
update public.kiro_offers set ends_at = now() - interval '1 minute' where company_id = :C1;
select pg_temp.ok('after the end date: the normal price again, by itself', pg_temp.as_val(pg_temp.u(1), 'select public.signup_status()') @> '{"quote":{"total_paise":1769882,"discount_paise":0}}');
select pg_temp.ok('the portal list shows it as ended', (select pg_temp.as_team(:F, 'select jsonb_agg(x) from public.admin_offers() x')) @> ('[{"shop_no":"' || (select shop_no from public.companies where id = :C1) || '","live":false}]')::jsonb);
select pg_temp.ok('MUST REFUSE: a CMO cannot see the discount list', pg_temp.as_team(:CM, 'select jsonb_agg(x) from public.admin_offers() x') ->> 'error' like 'not_allowed%');
select pg_temp.ok('MUST REFUSE: the app cannot read or write discounts', pg_temp.as_val(pg_temp.u(1), 'select count(*)::text::jsonb from public.kiro_offers') ->> 'error' like '%permission denied%'
  and pg_temp.as_val(pg_temp.u(1), 'select public.kiro_quote_for(gen_random_uuid())') ->> 'error' like '%permission denied%');
select n, case when ok then 'PASS' else 'FAIL' end as result, name, info from results order by n;
select count(*) filter (where ok) || ' passed, ' || count(*) filter (where not ok) || ' failed' as summary from results;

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
\set P1 '''{"owner_name":"Ravi Kumar","shop_name":"Ravi Cafe","mobile":"+91 98765 43210","outlet_type":"cafe"}'''

-- ---------- the price ----------
select pg_temp.ok('price: 14,999 + 18% GST = 17,698.82, in paise', public.kiro_plan_quote() @> '{"base_paise":1499900,"gst_paise":269982,"total_paise":1769882}');
select pg_temp.ok('price adds up (base + GST = total)', (public.kiro_plan_quote()->>'base_paise')::bigint + (public.kiro_plan_quote()->>'gst_paise')::bigint = (public.kiro_plan_quote()->>'total_paise')::bigint);

-- ---------- making the shop ----------
select pg_temp.ok('MUST REFUSE: email not confirmed yet', pg_temp.as_val(pg_temp.u(2), 'select public.signup_create_shop(' || quote_literal(:P1) || ')') ->> 'error' like '%confirm your email%');
select pg_temp.ok('MUST REFUSE: a KIRO staff login address', pg_temp.as_val(pg_temp.u(4), 'select public.signup_create_shop(' || quote_literal(:P1) || ')') ->> 'error' like 'not_allowed%');
select pg_temp.ok('MUST REFUSE: anon', pg_temp.as_anon('select public.signup_create_shop(''{}'')') like '%permission denied%');
select pg_temp.ok('MUST REFUSE: bad mobile', pg_temp.as_val(pg_temp.u(1), 'select public.signup_create_shop(''{"owner_name":"R","shop_name":"S","mobile":"12345"}'')') ->> 'error' like '%10-digit%');
select pg_temp.ok('MUST REFUSE: empty shop name', pg_temp.as_val(pg_temp.u(1), 'select public.signup_create_shop(''{"owner_name":"R","shop_name":" ","mobile":"9876543210"}'')') ->> 'error' like '%shop name%');
select pg_temp.ok('MUST REFUSE: unknown business type', pg_temp.as_val(pg_temp.u(1), 'select public.signup_create_shop(''{"owner_name":"R","shop_name":"S","mobile":"9876543210","outlet_type":"casino"}'')') ->> 'error' like '%type of business%');
create temp table made as select pg_temp.as_val(pg_temp.u(1), 'select public.signup_create_shop(' || quote_literal(:P1) || ')') j;
grant select on made to public;
select pg_temp.ok('shop made, with a shop number', (select j ? 'company_id' and j ->> 'shop_no' like 'KR-IN-%' and not (j->>'existing')::boolean from made), (select j::text from made));
\set C '(select (j->>''company_id'')::uuid from made)'
select pg_temp.ok('the owner is linked, mobile cleaned to 10 digits, email lower case',
  exists (select 1 from public.staff where company_id = :C and user_id = pg_temp.u(1)::uuid and role = 'owner' and mobile = '9876543210' and email = 'ravi@cafe.in'));
select pg_temp.ok('NOT usable before paying (company_active is false)', not public.company_active(:C));
select pg_temp.ok('status is incomplete', (select status from public.subscriptions where company_id = :C) = 'incomplete');
select pg_temp.ok('a second call gives back the same shop (safe retry)', pg_temp.as_val(pg_temp.u(1), 'select public.signup_create_shop(' || quote_literal(:P1) || ')') @> jsonb_build_object('company_id', :C, 'existing', true));
select pg_temp.ok('only one shop for this account', (select count(*) from public.staff where user_id = pg_temp.u(1)::uuid) = 1);
select pg_temp.ok('MUST REFUSE: the same mobile for another new owner', pg_temp.as_val(pg_temp.u(3), 'select public.signup_create_shop(''{"owner_name":"X","shop_name":"Y","mobile":"9876543210"}'')') ->> 'error' like '%mobile number is already used%');
select pg_temp.ok('signup_status: waiting for payment, with the price', pg_temp.as_val(pg_temp.u(1), 'select public.signup_status()') @> jsonb_build_object('status', 'incomplete', 'active', false, 'quote', jsonb_build_object('total_paise', 1769882)));
select pg_temp.ok('signup_status for someone with no shop', pg_temp.as_val(pg_temp.u(3), 'select public.signup_status()') @> '{"company_id":null}');

-- ---------- paying ----------
select pg_temp.ok('MUST REFUSE: the app cannot start or mark payments itself', pg_temp.as_val(pg_temp.u(1), 'select public.kiro_pay_begin(''' || pg_temp.u(1) || ''')') ->> 'error' like '%permission denied%'
  and pg_temp.as_val(pg_temp.u(1), 'select public.kiro_pay_mark_paid(gen_random_uuid(), ''pay_x'', 1, ''upi'')') ->> 'error' like '%permission denied%');
select pg_temp.ok('MUST REFUSE: anon cannot read payments', pg_temp.as_anon('select * from public.kiro_payments') like '%permission denied%');
do $$ begin perform public.kiro_pay_begin('00000000-0000-0000-0000-000000008803'); insert into results(name, ok) values ('MUST REFUSE: no shop, no payment', false);
exception when others then insert into results(name, ok, info) values ('MUST REFUSE: no shop, no payment', sqlerrm like 'not_allowed%', sqlerrm); end $$;
create temp table pay1 as select public.kiro_pay_begin(pg_temp.u(1)::uuid) j;
select pg_temp.ok('payment started for the exact total, with the owner details for Razorpay', (select j @> '{"amount_paise":1769882,"base_paise":1499900,"gst_paise":269982,"reused":false,"mobile":"9876543210","email":"ravi@cafe.in"}' from pay1), (select j::text from pay1));
\set K '(select (j->>''id'')::uuid from pay1)'
select public.kiro_pay_set_link(:K, 'plink_Test0001', 'https://rzp.io/i/abc123');
select pg_temp.ok('starting again within 25 minutes reuses the same link', public.kiro_pay_begin(pg_temp.u(1)::uuid) @> jsonb_build_object('id', :K, 'reused', true, 'short_url', 'https://rzp.io/i/abc123'));
select pg_temp.ok('the owner can read their payment (RLS)', pg_temp.as_val(pg_temp.u(1), 'select count(*)::text::jsonb from public.kiro_payments') = '1');
select pg_temp.ok('another person cannot (RLS)', pg_temp.as_val(pg_temp.u(3), 'select count(*)::text::jsonb from public.kiro_payments') = '0');
select pg_temp.ok('MUST REFUSE: the owner cannot change a payment', pg_temp.as_val(pg_temp.u(1), 'update public.kiro_payments set status = ''paid'' returning 1') ->> 'error' like '%permission denied%');
select pg_temp.ok('MUST REFUSE: a different amount', public.kiro_pay_mark_paid(:K, 'pay_Abcdef123', 1769800, 'upi') @> '{"ok":false,"reason":"amount_mismatch"}');
select pg_temp.ok('wrong amount: payment marked failed, shop still not usable', (select status from public.kiro_payments where id = :K) = 'failed' and not public.company_active(:C));
create temp table pay2 as select public.kiro_pay_begin(pg_temp.u(1)::uuid) j;
select pg_temp.ok('after a failed one, a new payment starts', (select (j->>'id')::uuid <> (select (j->>'id')::uuid from pay1) and not (j->>'reused')::boolean from pay2));
select public.kiro_pay_set_link((select (j->>'id')::uuid from pay2), 'plink_Test0002', 'https://rzp.io/i/def456');
select pg_temp.ok('found by its Razorpay link', public.kiro_pay_by_link('plink_Test0002') ->> 'id' = (select j->>'id' from pay2));
select pg_temp.ok('paid: ok', public.kiro_pay_mark_paid((select (j->>'id')::uuid from pay2), 'pay_Abcdef123', 1769882, 'upi') @> '{"ok":true,"already":false}');
select pg_temp.ok('now usable, active for about a year', public.company_active(:C) and (select status = 'active' and current_period_end between now() + interval '364 days' and now() + interval '366 days' from public.subscriptions where company_id = :C));
select pg_temp.ok('the payment is recorded (amount, Razorpay id) and logged', exists (select 1 from public.subscription_payments where company_id = :C and gateway_payment_id = 'pay_Abcdef123' and amount_minor = 1769882)
  and exists (select 1 from public.audit_log where company_id = :C and action = 'KIRO plan paid'));
select pg_temp.ok('marking it paid twice changes nothing (webhook + button)', public.kiro_pay_mark_paid((select (j->>'id')::uuid from pay2), 'pay_Abcdef123', 1769882, 'upi') @> '{"already":true}'
  and (select count(*) from public.subscription_payments where company_id = :C) = 1);
select pg_temp.ok('signup_status: active', pg_temp.as_val(pg_temp.u(1), 'select public.signup_status()') @> '{"active":true,"status":"active"}');
do $$ begin perform public.kiro_pay_begin('00000000-0000-0000-0000-000000008801'); insert into results(name, ok) values ('MUST REFUSE: paying again a year early', false);
exception when others then insert into results(name, ok, info) values ('MUST REFUSE: paying again a year early', sqlerrm like '%already paid%', sqlerrm); end $$;

-- ---------- mobile number + password ----------
select pg_temp.ok('mobile login finds the email (any way the number is typed)', public.mobile_login_lookup('+91 98765-43210') @> '{"ok":true,"email":"ravi@cafe.in"}');
select pg_temp.ok('MUST REFUSE: anon and app users cannot look up numbers', pg_temp.as_anon('select public.mobile_login_lookup(''9876543210'')') like '%permission denied%'
  and pg_temp.as_val(pg_temp.u(3), 'select public.mobile_login_lookup(''9876543210'')') ->> 'error' like '%permission denied%');
select pg_temp.ok('an unknown number: just "wrong" (no hint)', public.mobile_login_lookup('9123456780') @> '{"ok":false,"reason":"wrong"}');
select public.mobile_login_result('9876543210', false) from generate_series(1, 5);
select pg_temp.ok('5 wrong passwords lock the number for 15 minutes', public.mobile_login_lookup('9876543210') @> '{"ok":false,"reason":"locked"}');
update public.mobile_login_failures set at = now() - interval '16 minutes' where mobile = '9876543210';
select pg_temp.ok('after 15 minutes it works again', public.mobile_login_lookup('9876543210') @> '{"ok":true}');
select public.mobile_login_result('9876543210', false); select public.mobile_login_result('9876543210', true);
select pg_temp.ok('a right password clears the wrong tries', not exists (select 1 from public.mobile_login_failures where mobile = '9876543210'));
select pg_temp.ok('MUST REFUSE: a not-a-number', public.mobile_login_lookup('abc') @> '{"reason":"bad"}');

select n, case when ok then 'PASS' else 'FAIL' end as result, name, info from results order by n;
select count(*) filter (where ok) || ' passed, ' || count(*) filter (where not ok) || ' failed' as summary from results;

-- Tests for 0015 PhonePe online payments: what the browser (anon / signed-in) must NOT be able to do directly.
-- The happy paths run through the Edge Function in functions/tests/phonepe.test.ts against this same database.
\set ON_ERROR_STOP on
set client_min_messages = warning;
grant usage on schema public to service_role; grant all on all tables in schema public to service_role;
create temp table results (n serial, name text, ok boolean, info text);
grant all on results to public; grant usage on sequence results_n_seq to public;
create or replace function pg_temp.ok(name text, cond boolean, info text default '') returns void language sql as $$ insert into results(name, ok, info) values (name, coalesce(cond,false), info) $$;
create or replace function pg_temp.refused(name text, q text) returns void language plpgsql as $$
begin
  begin execute q; exception when others then insert into results(name, ok, info) values (name, true, sqlerrm); return; end;
  insert into results(name, ok, info) values (name, false, 'was allowed');
end $$;
create or replace function pg_temp.as_user(u text) returns void language plpgsql as $$
begin perform set_config('request.jwt.claims', json_build_object('sub', u, 'role', 'authenticated')::text, false); end $$;
\set A '''aaaaaaaa-0000-0000-0000-000000000001'''
\set OWN '''00000000-0000-0000-0000-0000000000a1'''
\set CSH '''00000000-0000-0000-0000-0000000000a3'''
delete from public.online_payments; delete from public.phonepe_tokens; delete from public.shop_payment_accounts;

-- server connects a test account (as the Edge Function would)
set role service_role;
select pg_temp.ok('owner can save a PhonePe account (server)', (public.pp_save_account(:A, :OWN, 'TESTCLIENT_1', 1, 'secret-ABCDEFGH', 'test', repeat('ab', 32)) ->> 'provider') = 'phonepe');
select pg_temp.refused('MUST REFUSE: cashier saves a PhonePe account', $q$ select public.pp_save_account('aaaaaaaa-0000-0000-0000-000000000001', '00000000-0000-0000-0000-0000000000a3', 'TESTCLIENT_1', 1, 'secret-ABCDEFGH', 'test', repeat('ab', 32)) $q$);
select pg_temp.refused('MUST REFUSE: webhook hash that is not SHA-256 hex', $q$ select public.pp_save_account('aaaaaaaa-0000-0000-0000-000000000001', '00000000-0000-0000-0000-0000000000a1', 'TESTCLIENT_1', 1, 'secret-ABCDEFGH', 'test', 'plain-password') $q$);
create temp table b1 as select public.pp_begin(:A, :CSH, 'bill-1', 'A/1', 10000, 'test', 900) r;
select pg_temp.ok('payment starts with merchantOrderId KIRO+id and first check 20 s later',
  (select (r ->> 'merchant_order_id') = 'KIRO' || replace(r ->> 'id', '-', '') from b1)
  and (select next_check_at between created_at + interval '19 seconds' and created_at + interval '21 seconds' from public.online_payments where bill_ref = 'bill-1'));
select pg_temp.refused('MUST REFUSE: expiry outside PhonePe''s 300-3600 s', $q$ select public.pp_begin('aaaaaaaa-0000-0000-0000-000000000001', '00000000-0000-0000-0000-0000000000a3', 'bill-2', null, 10000, 'test', 120) $q$);
select pg_temp.refused('MUST REFUSE: checkout link that is not on phonepe.com',
  $q$ select public.pp_order_created((select id from public.online_payments where bill_ref='bill-1'), 'OMO123456', 'https://evil.example.com/pay', null) $q$);
select pg_temp.refused('MUST REFUSE: link on a look-alike host (phonepe.com.evil.io)',
  $q$ select public.pp_order_created((select id from public.online_payments where bill_ref='bill-1'), 'OMO123456', 'https://phonepe.com.evil.io/pay', null) $q$);
select pg_temp.refused('MUST REFUSE: paid without a PhonePe transaction id',
  $q$ update public.online_payments set status = 'paid', paid_at = now() where bill_ref = 'bill-1' $q$);
select pg_temp.ok('schedule: 3 s, 6 s, 10 s, 30 s then 1 min',
  public.pp_next_gap(interval '25 s') = interval '3 s' and public.pp_next_gap(interval '60 s') = interval '6 s'
  and public.pp_next_gap(interval '120 s') = interval '10 s' and public.pp_next_gap(interval '200 s') = interval '30 s'
  and public.pp_next_gap(interval '600 s') = interval '60 s');
reset role;

-- the browser
set role authenticated; select pg_temp.as_user(:OWN);
select pg_temp.refused('MUST REFUSE: owner''s browser calls pp_begin directly', $q$ select public.pp_begin('aaaaaaaa-0000-0000-0000-000000000001', '00000000-0000-0000-0000-0000000000a1', 'x', null, 10000, 'test', 900) $q$);
select pg_temp.refused('MUST REFUSE: owner''s browser marks a payment paid', $q$ select public.pay_mark((select id from public.online_payments limit 1), 'paid', 'OM1234567', 'upi', 10000, null) $q$);
select pg_temp.refused('MUST REFUSE: owner''s browser reads PhonePe secret', $q$ select * from public.pp_creds_for('aaaaaaaa-0000-0000-0000-000000000001', '00000000-0000-0000-0000-0000000000a1') $q$);
select pg_temp.refused('MUST REFUSE: browser reads the token cache', $q$ select * from public.phonepe_tokens $q$);
select pg_temp.refused('MUST REFUSE: browser reads the webhook hash', $q$ select webhook_hash from public.shop_payment_accounts $q$);
select pg_temp.refused('MUST REFUSE: browser runs the reconcile list', $q$ select * from public.pp_due(10) $q$);
select pg_temp.ok('owner''s browser sees which gateway is connected (no secrets)', (select provider from public.shop_payment_accounts) = 'phonepe');
select pg_temp.ok('my_shop: owner gets own shop and role', (public.my_shop() ->> 'role') = 'owner' and (public.my_shop() #>> '{company,id}') = 'aaaaaaaa-0000-0000-0000-000000000001');
select pg_temp.as_user('00000000-0000-0000-0000-0000000000b1');
select pg_temp.ok('my_shop: another shop''s owner gets their own shop, not shop A', (public.my_shop() #>> '{company,id}') <> 'aaaaaaaa-0000-0000-0000-000000000001');
select pg_temp.as_user('00000000-0000-0000-0000-0000000000ff');
select pg_temp.ok('my_shop: a stranger gets nothing', public.my_shop() is null);
select pg_temp.as_user(:OWN);
select pg_temp.ok('owner''s browser sees the payment', (select count(*) from public.online_payments where bill_ref = 'bill-1') = 1);
select pg_temp.refused('MUST REFUSE: browser starts a Paytm payment', $q$ select public.pt_begin('aaaaaaaa-0000-0000-0000-000000000001', '00000000-0000-0000-0000-0000000000a1', 'x', null, 10000, 'test') $q$);
select pg_temp.refused('MUST REFUSE: browser reads the Paytm merchant key', $q$ select * from public.pt_creds_for('aaaaaaaa-0000-0000-0000-000000000001', '00000000-0000-0000-0000-0000000000a1') $q$);
select pg_temp.refused('MUST REFUSE: browser saves a Paytm account', $q$ select public.pt_save_account('aaaaaaaa-0000-0000-0000-000000000001', '00000000-0000-0000-0000-0000000000a1', 'KIROTEST1', 'kkkkkkkkKKKKKKKK', 'test') $q$);
reset role;
set role service_role;
select pg_temp.refused('MUST REFUSE: Paytm key that is not 16 characters', $q$ select public.pt_save_account('aaaaaaaa-0000-0000-0000-000000000001', '00000000-0000-0000-0000-0000000000a1', 'KIROTEST1', 'short', 'test') $q$);
select pg_temp.refused('MUST REFUSE: Paytm QR text that is not a UPI link', $q$ update public.online_payments set qr_data = 'https://evil.example/pay' where bill_ref = 'bill-1' $q$);
reset role;
set role anon;
select pg_temp.refused('MUST REFUSE: anon calls my_shop', $q$ select public.my_shop() $q$);
select pg_temp.refused('MUST REFUSE: anon calls pp_take_check', $q$ select public.pp_take_check(gen_random_uuid()) $q$);
reset role;

select format('%s %s  %s', case when ok then 'PASS' else 'FAIL' end, name, case when ok then '' else info end) from results order by n;
select format(' %s passed, %s failed', count(*) filter (where ok), count(*) filter (where not ok)) from results;

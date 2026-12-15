-- Tests for 0009 online payments. Run after 10_backend_tests.sql (uses its people and shops).
\set ON_ERROR_STOP on
set client_min_messages = warning;
-- Supabase gives service_role full table rights by default; copy that here.
grant usage on schema public to service_role; grant all on all tables in schema public to service_role;
create temp table results (n serial, name text, ok boolean, info text);
grant all on results to public; grant usage on sequence results_n_seq to public;
create or replace function pg_temp.as_user(u text) returns void language plpgsql as $$
begin perform set_config('request.jwt.claims', json_build_object('sub', u, 'role', 'authenticated')::text, false); end $$;
create or replace function pg_temp.ok(name text, cond boolean, info text default '') returns void language sql as $$ insert into results(name, ok, info) values (name, coalesce(cond,false), info) $$;
create or replace function pg_temp.refused(name text, q text) returns void language plpgsql as $$
begin
  begin execute q; exception when others then insert into results(name, ok, info) values (name, true, sqlerrm); return; end;
  insert into results(name, ok, info) values (name, false, 'was allowed');
end $$;
create or replace function pg_temp.rows_changed(q text) returns int language plpgsql as $$ declare n int; begin execute q; get diagnostics n = row_count; return n; end $$;
\set A '''aaaaaaaa-0000-0000-0000-000000000001'''
\set OWN '''00000000-0000-0000-0000-0000000000a1'''
\set MGR '''00000000-0000-0000-0000-0000000000a2'''
\set CSH '''00000000-0000-0000-0000-0000000000a3'''
\set CAP '''00000000-0000-0000-0000-0000000000a4'''
\set OWB '''00000000-0000-0000-0000-0000000000b1'''

-- ===== connecting keys (the Edge Function runs as service_role)
set role service_role;
select pg_temp.refused('MUST REFUSE: a manager connects Razorpay', $q$select public.pay_save_keys('aaaaaaaa-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000000a2','rzp_test_ABCDEFGHIJKLMN','abcdefghijklmnopqrstuvwx')$q$);
select pg_temp.refused('MUST REFUSE: shop B''s owner connects keys to shop A', $q$select public.pay_save_keys('aaaaaaaa-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000000b1','rzp_test_ABCDEFGHIJKLMN','abcdefghijklmnopqrstuvwx')$q$);
select pg_temp.refused('MUST REFUSE: a malformed Key ID', $q$select public.pay_save_keys('aaaaaaaa-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000000a1','sk_test_123','abcdefghijklmnopqrstuvwx')$q$);
select pg_temp.refused('MUST REFUSE: a secret with spaces or quotes', $q$select public.pay_save_keys('aaaaaaaa-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000000a1','rzp_test_ABCDEFGHIJKLMN','abc def''; drop table x;--')$q$);
select pg_temp.ok('owner connects test keys', (select public.pay_save_keys(:A, :OWN, 'rzp_test_ABCDEFGHIJKLMN', 'abcdefghijklmnopqrstuvwx')->>'mode') = 'test');
reset role;
select pg_temp.ok('the secret is in Vault, not in the table', (select count(*) from vault.secrets where secret = 'abcdefghijklmnopqrstuvwx') = 1
  and not exists (select 1 from information_schema.columns where table_name = 'shop_payment_accounts' and column_name ilike '%secret%' and column_name <> 'secret_id'));
select public.pay_save_keys(:A, :OWN, 'rzp_test_ABCDEFGHIJKLMN', 'zyxwvutsrqponmlkjihgfedc');
select pg_temp.ok('owner reconnects: same Vault entry updated, no stray secrets', (select count(*) from vault.secrets) = 1 and (select secret from vault.secrets) = 'zyxwvutsrqponmlkjihgfedc');
set role service_role;
select pg_temp.ok('cashier may fetch keys for a payment', (select key_secret from public.pay_keys_for(:A, :CSH)) = 'zyxwvutsrqponmlkjihgfedc');
select pg_temp.refused('MUST REFUSE: a captain fetches keys', $q$select * from public.pay_keys_for('aaaaaaaa-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000000a4')$q$);
select pg_temp.refused('MUST REFUSE: shop B''s owner fetches shop A''s keys', $q$select * from public.pay_keys_for('aaaaaaaa-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000000b1')$q$);
reset role;

-- ===== browsers can never reach the secret or the server functions
select pg_temp.as_user('00000000-0000-0000-0000-0000000000a1'); set role authenticated;
select pg_temp.ok('owner sees the shop is connected (key id and mode)', (select mode from public.shop_payment_accounts) = 'test');
select pg_temp.refused('MUST REFUSE: owner reads secret_id from the browser', $q$select secret_id from public.shop_payment_accounts$q$);
select pg_temp.refused('MUST REFUSE: owner reads Vault from the browser', $q$select * from vault.decrypted_secrets$q$);
select pg_temp.refused('MUST REFUSE: owner calls pay_keys_for from the browser', $q$select * from public.pay_keys_for('aaaaaaaa-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000000a1')$q$);
select pg_temp.refused('MUST REFUSE: owner calls pay_mark from the browser (fake "paid")', $q$select public.pay_mark(gen_random_uuid(),'paid','pay_FAKE123456',null,100,null)$q$);
select pg_temp.refused('MUST REFUSE: owner inserts a payment row directly', $q$insert into public.online_payments (company_id, mode, bill_ref, amount_paise, created_by) values ('aaaaaaaa-0000-0000-0000-000000000001','test','x',100,'00000000-0000-0000-0000-0000000000a1')$q$);
reset role;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000b1'); set role authenticated;
select pg_temp.ok('MUST REFUSE: shop B sees nothing of shop A''s Razorpay (0 rows)', (select count(*) from public.shop_payment_accounts) = 0);
reset role;
set role anon;
select pg_temp.refused('MUST REFUSE: anonymous reads payment accounts', $q$select key_id from public.shop_payment_accounts$q$);
reset role;

-- ===== taking a payment
set role service_role;
select pg_temp.refused('MUST REFUSE: a captain starts a payment', $q$select public.pay_begin('aaaaaaaa-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000000a4','ord-1','A/1',10500,'test')$q$);
select pg_temp.refused('MUST REFUSE: amount below ₹1', $q$select public.pay_begin('aaaaaaaa-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000000a3','ord-1','A/1',99,'test')$q$);
select pg_temp.refused('MUST REFUSE: amount above ₹5 lakh', $q$select public.pay_begin('aaaaaaaa-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000000a3','ord-1','A/1',50000001,'test')$q$);
select pg_temp.refused('MUST REFUSE: bill reference with odd characters', $q$select public.pay_begin('aaaaaaaa-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000000a3','ord 1;--','A/1',10500,'test')$q$);
create temp table p1 as select public.pay_begin(:A, :CSH, 'ord-1', 'A/1', 10500, 'test') id;
select pg_temp.ok('cashier starts a ₹105 payment', (select status from public.online_payments where id = (select id from p1)) = 'creating');
select public.pay_link_created((select id from p1), 'plink_TEST000001', 'https://rzp.io/i/abc123');
select pg_temp.ok('link saved', (select status = 'created' and short_url = 'https://rzp.io/i/abc123' from public.online_payments where id = (select id from p1)));
select pg_temp.refused('MUST REFUSE: marked paid with the wrong amount', format($q$select public.pay_mark(%L,'paid','pay_TEST000001','upi',10000,null)$q$, (select id from p1)));
select pg_temp.ok('still waiting after the wrong amount', (select status from public.online_payments where id = (select id from p1)) = 'created');
select pg_temp.ok('marked paid with Razorpay''s payment id and the exact amount', public.pay_mark((select id from p1), 'paid', 'pay_TEST000001', 'upi', 10500, null) = 'paid');
select pg_temp.ok('paid is final: a later "cancelled" does not change it', public.pay_mark((select id from p1), 'cancelled', null, null, null, 'x') = 'paid'
  and (select status from public.online_payments where id = (select id from p1)) = 'paid');
select pg_temp.ok('payment is in the audit log', (select count(*) from public.audit_log where action = 'Online payment received' and detail like '%₹105.00%pay_TEST000001%') = 1);
create temp table p2 as select public.pay_begin(:A, :MGR, 'ord-2', null, 20000, 'test') id;
select public.pay_link_created((select id from p2), 'plink_TEST000002', 'https://rzp.io/i/def456');
select pg_temp.refused('MUST REFUSE: the same Razorpay payment counted for two bills', format($q$select public.pay_mark(%L,'paid','pay_TEST000001','upi',20000,null)$q$, (select id from p2)));
select pg_temp.ok('a cancelled link stays cancelled', public.pay_mark((select id from p2), 'cancelled', null, null, null, 'cashier cancelled') = 'cancelled'
  and public.pay_mark((select id from p2), 'paid', 'pay_TEST000002', 'upi', 20000, null) = 'cancelled');
select pg_temp.ok('a cashier can look up the payment', (select count(*) from public.pay_get((select id from p1), :CSH)) = 1);
select pg_temp.ok('MUST REFUSE: shop B''s owner looks up shop A''s payment (0 rows)', (select count(*) from public.pay_get((select id from p1), :OWB)) = 0);
reset role;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000a3'); set role authenticated;
select pg_temp.ok('cashier reads the shop''s online payments', (select count(*) from public.online_payments) = 2);
select pg_temp.ok('MUST REFUSE: cashier edits a payment to paid (no row changed)', (select count(*) from public.online_payments where status = 'paid') = 1);
select pg_temp.refused('MUST REFUSE: cashier updates a payment row', $q$update public.online_payments set status = 'paid'$q$);
reset role;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000b1'); set role authenticated;
select pg_temp.ok('MUST REFUSE: shop B reads shop A''s payments (0 rows)', (select count(*) from public.online_payments) = 0);
reset role;

-- ===== disconnect
set role service_role;
select pg_temp.refused('MUST REFUSE: a cashier disconnects', $q$select public.pay_remove_keys('aaaaaaaa-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000000a3')$q$);
select public.pay_remove_keys(:A, :OWN);
reset role;
select pg_temp.ok('owner disconnects: row and Vault secret gone', (select count(*) from public.shop_payment_accounts) = 0 and (select count(*) from vault.secrets) = 0);
select pg_temp.ok('old payments are kept after disconnect', (select count(*) from public.online_payments) = 2);
reset role;

select case when ok then 'PASS ' else 'FAIL ' end || name || case when not ok then '  [' || info || ']' else '' end from results order by n;
select count(*) filter (where ok) || ' passed, ' || count(*) filter (where not ok) || ' failed' from results;

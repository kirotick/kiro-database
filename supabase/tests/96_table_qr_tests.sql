-- Tests for 0020_table_qr_ordering.sql. Runs after 10_backend_tests.sql data (Shop A: owner a1, manager a2, cashier a3, waiter a4).
-- The customer side (pricing with the bill engine, payment) runs through the Edge Function in functions/tests/table.test.ts.
\set ON_ERROR_STOP on
set client_min_messages = warning;
grant usage on schema public to service_role; grant all on all tables in schema public to service_role;
create temp table results (n serial, name text, ok boolean, info text);
grant all on results to public; grant usage on sequence results_n_seq to public;
create or replace function pg_temp.ok(name text, cond boolean, info text default '') returns void language sql as $$ insert into results(name, ok, info) values (name, coalesce(cond,false), info) $$;
create or replace function pg_temp.refused(name text, q text) returns void language plpgsql as $$
begin begin execute q; exception when others then insert into results(name, ok, info) values (name, true, sqlerrm); return; end;
insert into results(name, ok, info) values (name, false, 'was allowed'); end $$;
create or replace function pg_temp.as_user(u text) returns void language plpgsql as $$
begin perform set_config('request.jwt.claims', json_build_object('sub', u, 'role', 'authenticated')::text, false); end $$;
\set A '''aaaaaaaa-0000-0000-0000-000000000001'''
-- a kitchen login for Shop A, and an owner for Shop B
insert into auth.users (id, email, email_confirmed_at) values ('00000000-0000-0000-0000-0000000000a6','kitchen@shopa.in', now()), ('00000000-0000-0000-0000-0000000000b9','ownerb@shopb.in', now()) on conflict do nothing;
insert into public.staff (company_id, user_id, email, name, role) values
 ('aaaaaaaa-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000000a6','kitchen@shopa.in','Cook','kitchen'),
 ('bbbbbbbb-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000000b9','ownerb@shopb.in','Bina','owner');
create temp table m (menu jsonb, tables jsonb); grant select on m to public;
insert into m values (
 '{"cats":[{"id":"c1","name":"Dosa"}],"ctx":{"regime":"regular","pricesIncludeTax":false,"roundToRupee":true},
   "items":[{"id":"i1","catId":"c1","name":"Masala Dosa","pricePaise":12000,"foodType":"veg","tax":[{"code":"CGST","bp":250},{"code":"SGST","bp":250}],"variants":[]},
            {"id":"i2","catId":"c1","name":"Coffee","pricePaise":4000,"tax":[{"code":"CGST","bp":250},{"code":"SGST","bp":250}],"variants":[{"name":"Large","pricePaise":6000}]}]}'::jsonb,
 '[{"tableId":"t1","name":"T1","area":"Hall"},{"tableId":"t2","name":"T2","area":"Hall"},{"tableId":"t3","name":"Roof 1","area":"Roof"}]'::jsonb);

-- publish: who may
select pg_temp.as_user('00000000-0000-0000-0000-0000000000a3'); set role authenticated;
select pg_temp.refused('MUST REFUSE: cashier publishes the QR menu', $q$select public.qr_publish('aaaaaaaa-0000-0000-0000-000000000001', true, 'staff', (select menu from m), (select tables from m))$q$);
reset role; select pg_temp.as_user('00000000-0000-0000-0000-0000000000b9'); set role authenticated;
select pg_temp.refused('MUST REFUSE: owner of shop B publishes for shop A', $q$select public.qr_publish('aaaaaaaa-0000-0000-0000-000000000001', true, 'staff', (select menu from m), (select tables from m))$q$);
reset role; select pg_temp.as_user('00000000-0000-0000-0000-0000000000a2'); set role authenticated;
select pg_temp.refused('MUST REFUSE: pay-first without an online payment account', $q$select public.qr_publish('aaaaaaaa-0000-0000-0000-000000000001', true, 'pay_first', (select menu from m), (select tables from m))$q$);
select pg_temp.refused('MUST REFUSE: menu price in rupees with decimals', $q$select public.qr_publish('aaaaaaaa-0000-0000-0000-000000000001', true, 'staff', jsonb_set((select menu from m), '{items,0,pricePaise}', '120.5'), (select tables from m))$q$);
select pg_temp.refused('MUST REFUSE: unknown tax code', $q$select public.qr_publish('aaaaaaaa-0000-0000-0000-000000000001', true, 'staff', jsonb_set((select menu from m), '{items,0,tax,0,code}', '"XYZ"'), (select tables from m))$q$);
select pg_temp.refused('MUST REFUSE: tax over 100%', $q$select public.qr_publish('aaaaaaaa-0000-0000-0000-000000000001', true, 'staff', jsonb_set((select menu from m), '{items,0,tax,0,bp}', '20000'), (select tables from m))$q$);
select pg_temp.refused('MUST REFUSE: table with a bad id', $q$select public.qr_publish('aaaaaaaa-0000-0000-0000-000000000001', true, 'staff', (select menu from m), '[{"tableId":"t 1;drop","name":"X"}]')$q$);
create temp table pub as select public.qr_publish(:A, true, 'staff', (select menu from m), (select tables from m)) j;
reset role; grant select on pub to public;
select pg_temp.ok('manager publishes: 3 tables with QR tokens', (select jsonb_array_length(j -> 'tables') = 3 and (select bool_and(x ->> 'token' ~ '^[2-9A-HJ-NP-Z]{20}$') from jsonb_array_elements(j -> 'tables') x) from pub), (select j::text from pub));
create temp table tok as select x ->> 'tableId' tid, x ->> 'token' token from pub, jsonb_array_elements(j -> 'tables') x; grant select on tok to public;
create or replace function pg_temp.tk(t text) returns text language sql as $$ select token from tok where tid = t $$;

-- republish keeps tokens; a removed table stops working
select pg_temp.as_user('00000000-0000-0000-0000-0000000000a1'); set role authenticated;
create temp table pub2 as select public.qr_publish(:A, true, 'staff', (select menu from m), '[{"tableId":"t1","name":"T1 window","area":"Hall"},{"tableId":"t2","name":"T2","area":"Hall"}]'::jsonb) j;
reset role;
select pg_temp.ok('republish keeps the printed QR (same token) and renames', (select x ->> 'token' = pg_temp.tk('t1') and x ->> 'name' = 'T1 window' from pub2, jsonb_array_elements(j -> 'tables') x where x ->> 'tableId' = 't1'));
select pg_temp.ok('table left out of the list: its QR stops', (public.qr_lookup(pg_temp.tk('t3')) ->> 'error') = 'not_found');

-- customer lookups (service role only)
select pg_temp.ok('QR lookup: shop, table and menu', (select (r ->> 'ok')::boolean and r ->> 'table' = 'T1 window' and r ->> 'shop' = 'Shop A' and jsonb_array_length(r -> 'menu' -> 'items') = 2 from (select public.qr_lookup(pg_temp.tk('t1')) r) x));
select pg_temp.ok('made-up QR: not found', (public.qr_lookup('ABCDEFGHJKLMNPQRSTUV') ->> 'error') = 'not_found');
select pg_temp.ok('badly formed QR: not found (no error)', (public.qr_lookup('x''; drop table x') ->> 'error') = 'not_found');
select pg_temp.as_user('00000000-0000-0000-0000-0000000000a1'); set role anon;
select pg_temp.refused('MUST REFUSE: anon calls qr_lookup directly', $q$select public.qr_lookup('AAAA')$q$);
select pg_temp.refused('MUST REFUSE: anon places an order directly (skipping server pricing)', $q$select public.qr_place('AAAA', '[{}]', 100, '', 'abcdefgh', repeat('a',64))$q$);
select pg_temp.refused('MUST REFUSE: anon reads guest orders', $q$select * from public.guest_orders$q$);
reset role; set role authenticated;
select pg_temp.refused('MUST REFUSE: signed-in user places an order directly', $q$select public.qr_place('AAAA', '[{}]', 100, '', 'abcdefgh', repeat('a',64))$q$);
select pg_temp.refused('MUST REFUSE: signed-in user reads gateway keys', $q$select * from public.qr_keys_for('aaaaaaaa-0000-0000-0000-000000000001')$q$);
select pg_temp.refused('MUST REFUSE: signed-in user reads QR tokens table', $q$select token from public.qr_tables$q$);
select pg_temp.refused('MUST REFUSE: signed-in user reads the published menu table', $q$select menu from public.qr_shops$q$);
reset role;

-- staff-mode order: placed, idempotent, private to its key
\set L '''[{"itemId":"i1","name":"Masala Dosa","unitPricePaise":12000,"qty":2,"taxComponents":[{"code":"CGST","bp":250},{"code":"SGST","bp":250}]}]'''
create temp table o1 as select public.qr_place(pg_temp.tk('t1'), :L::jsonb, 25200, 'less spicy', 'idem-0001', repeat('a', 64)) j; grant select on o1 to public;
select pg_temp.ok('staff mode: order placed', (select j ->> 'status' = 'placed' from o1));
select pg_temp.ok('same send twice: same order back', (select (public.qr_place(pg_temp.tk('t1'), :L::jsonb, 25200, '', 'idem-0001', repeat('a', 64)) ->> 'id') = j ->> 'id' from o1));
select pg_temp.ok('MUST REFUSE: someone else reuses the send id', (public.qr_place(pg_temp.tk('t1'), :L::jsonb, 25200, '', 'idem-0001', repeat('b', 64)) ->> 'error') = 'not_found');
select pg_temp.ok('customer sees own order with own key', (select (public.qr_guest_status((j ->> 'id')::uuid, repeat('a', 64)) ->> 'status') = 'placed' from o1));
select pg_temp.ok('MUST REFUSE: another key cannot see the order', (select (public.qr_guest_status((j ->> 'id')::uuid, repeat('c', 64)) ->> 'error') = 'not_found' from o1));

-- inbox and taking
select pg_temp.as_user('00000000-0000-0000-0000-0000000000a4'); set role authenticated;
select pg_temp.ok('waiter sees the order in the inbox', (select jsonb_array_length(public.qr_inbox(:A))) = 1);
reset role; select pg_temp.as_user('00000000-0000-0000-0000-0000000000b9'); set role authenticated;
select pg_temp.refused('MUST REFUSE: shop B reads shop A''s inbox', $q$select public.qr_inbox('aaaaaaaa-0000-0000-0000-000000000001')$q$);
select pg_temp.refused('MUST REFUSE: shop B takes shop A''s order', format('select public.qr_take(%L)', (select j ->> 'id' from o1)));
reset role; select pg_temp.as_user('00000000-0000-0000-0000-0000000000a6'); set role authenticated;
select pg_temp.refused('MUST REFUSE: kitchen accepts an unpaid order', format('select public.qr_take(%L)', (select j ->> 'id' from o1)));
reset role; select pg_temp.as_user('00000000-0000-0000-0000-0000000000a4'); set role authenticated;
select pg_temp.ok('first device takes it', (select (public.qr_take((j ->> 'id')::uuid) ->> 'ok')::boolean from o1));
select pg_temp.ok('second device does not (no double KOT)', (select not (public.qr_take((j ->> 'id')::uuid) ->> 'ok')::boolean from o1));
select pg_temp.ok('inbox is empty after taking', (select jsonb_array_length(public.qr_inbox(:A))) = 0);
reset role;

-- reject
create temp table o2 as select public.qr_place(pg_temp.tk('t2'), :L::jsonb, 25200, '', 'idem-0002', repeat('d', 64)) j; grant select on o2 to public;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000a3'); set role authenticated;
select pg_temp.refused('MUST REFUSE: reject without a reason', format('select public.qr_reject(%L, %L)', (select j ->> 'id' from o2), ' '));
select pg_temp.ok('cashier rejects with a reason', (select (public.qr_reject((j ->> 'id')::uuid, 'Dosa batter finished') ->> 'ok')::boolean from o2));
reset role;
select pg_temp.ok('customer sees "rejected" and the reason', (select r ->> 'status' = 'rejected' and r ->> 'reject_reason' = 'Dosa batter finished' from (select public.qr_guest_status((j ->> 'id')::uuid, repeat('d', 64)) r from o2) x));

-- rate limit: 15 per table per 10 minutes
do $$ begin for i in 3..16 loop perform public.qr_place(pg_temp.tk('t2'), '[{"itemId":"i1","qty":1}]'::jsonb, 12600, '', 'idem-' || lpad(i::text, 4, '0'), repeat('e', 64)); end loop; end $$;
select pg_temp.ok('16th order from one table in 10 minutes: refused', (public.qr_place(pg_temp.tk('t2'), :L::jsonb, 25200, '', 'idem-0099', repeat('e', 64)) ->> 'error') = 'too_many');

-- turned off: QR shows "off"
select pg_temp.as_user('00000000-0000-0000-0000-0000000000a1'); set role authenticated;
select public.qr_publish(:A, false, 'staff', (select menu from m), (select tables from m));
reset role;
select pg_temp.ok('turned off: customers see "off"', (public.qr_lookup(pg_temp.tk('t1')) ->> 'error') = 'off');
select pg_temp.ok('turned off: no new orders', (public.qr_place(pg_temp.tk('t1'), :L::jsonb, 25200, '', 'idem-0100', repeat('a', 64)) ->> 'error') = 'off');

-- rotate a QR
select pg_temp.as_user('00000000-0000-0000-0000-0000000000a3'); set role authenticated;
select pg_temp.refused('MUST REFUSE: cashier replaces a QR', $q$select public.qr_rotate('aaaaaaaa-0000-0000-0000-000000000001', 't1')$q$);
reset role; select pg_temp.as_user('00000000-0000-0000-0000-0000000000a2'); set role authenticated;
create temp table rot as select public.qr_rotate(:A, 't1') j;
reset role; grant select on rot to public;
select pg_temp.ok('new QR: old token stops, new one is different', (public.qr_lookup(pg_temp.tk('t1')) ->> 'error') = 'not_found'
  and (select x ->> 'token' <> pg_temp.tk('t1') from rot, jsonb_array_elements(j -> 'tables') x where x ->> 'tableId' = 't1'));

-- pay first: connect a PhonePe test account (server), publish pay_first, place, pay, paid -> inbox -> kitchen may take
set role service_role;
select public.pp_save_account(:A, '00000000-0000-0000-0000-0000000000a1', 'TESTCLIENT_1', 1, 'secret-ABCDEFGH', 'test', repeat('ab', 32));
reset role;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000a1'); set role authenticated;
select public.qr_publish(:A, true, 'pay_first', (select menu from m), (select tables from m));
reset role;
create temp table rt as select x ->> 'token' token from rot, jsonb_array_elements(j -> 'tables') x where x ->> 'tableId' = 't1'; grant select on rt to public;
create temp table o3 as select public.qr_place((select token from rt), :L::jsonb, 25200, '', 'idem-0201', repeat('f', 64)) j; grant select on o3 to public;
select pg_temp.ok('pay first: order waits for payment', (select j ->> 'status' = 'awaiting_payment' from o3));
select pg_temp.as_user('00000000-0000-0000-0000-0000000000a4'); set role authenticated;
select pg_temp.ok('unpaid pay-first order is NOT in the inbox (no KOT before payment)', not exists (select 1 from jsonb_array_elements(public.qr_inbox(:A)) x where x ->> 'id' = (select j ->> 'id' from o3)));
reset role;
select pg_temp.ok('MUST REFUSE: payment started with the wrong key', (select (public.qr_pay_begin((j ->> 'id')::uuid, repeat('0', 64)) ->> 'error') = 'not_found' from o3));
create temp table p3 as select public.qr_pay_begin((j ->> 'id')::uuid, repeat('f', 64)) j from o3; grant select on p3 to public;
select pg_temp.ok('payment started on the shop''s PhonePe account for the exact total', (select j ->> 'provider' = 'phonepe' and (j ->> 'amount')::bigint = 25200 and j ->> 'merchant_order_id' ~ '^KIRO[0-9a-f]{32}$' from p3));
select pg_temp.ok('the payment belongs to the guest order, no staff member', (select created_by is null and guest_order_id = (select (j ->> 'id')::uuid from o3) from public.online_payments where id = (select (j ->> 'payment_id')::uuid from p3)));
select pg_temp.ok('asking again reuses the same payment', (select (public.qr_pay_begin((o3.j ->> 'id')::uuid, repeat('f', 64)) ->> 'payment_id') = p3.j ->> 'payment_id' from o3, p3));
-- the gateway confirms (as the phonepe function does)
set role service_role;
select public.pp_order_created((select (j ->> 'payment_id')::uuid from p3), 'OMO123456789', 'https://mercury-uat.phonepe.com/transact/x', null);
select public.pay_mark((select (j ->> 'payment_id')::uuid from p3), 'paid', 'TXN123456789', 'upi', 25200, null);
reset role;
select pg_temp.ok('gateway paid → order paid', (select status = 'paid' from public.guest_orders where id = (select (j ->> 'id')::uuid from o3)));
select pg_temp.as_user('00000000-0000-0000-0000-0000000000a6'); set role authenticated;
create temp table ib as select public.qr_inbox(:A) j; grant select on ib to public;
select pg_temp.ok('paid order in the inbox with the gateway''s payment id', (select x ->> 'status' = 'paid' and x -> 'payment' ->> 'gatewayId' = 'TXN123456789' from ib, jsonb_array_elements(ib.j) x where x ->> 'id' = (select j ->> 'id' from o3)));
select pg_temp.ok('kitchen device can take a PAID order (direct KOT)', (select (public.qr_take((j ->> 'id')::uuid) ->> 'ok')::boolean from o3));
reset role;
create temp table o4 as select public.qr_place((select token from rt), :L::jsonb, 25200, '', 'idem-0202', repeat('9', 64)) j; grant select on o4 to public;
update public.guest_orders set status = 'paid', payment_id = (select (j ->> 'payment_id')::uuid from p3) where id = (select (j ->> 'id')::uuid from o4);
select pg_temp.as_user('00000000-0000-0000-0000-0000000000a3'); set role authenticated;
select pg_temp.refused('MUST REFUSE: rejecting a paid order', format('select public.qr_reject(%L, %L)', (select j ->> 'id' from o4), 'no reason'));
reset role;
-- expiry after 30 minutes unpaid
create temp table o5 as select public.qr_place((select token from rt), :L::jsonb, 25200, '', 'idem-0203', repeat('8', 64)) j; grant select on o5 to public;
update public.guest_orders set created_at = now() - interval '31 minutes' where id = (select (j ->> 'id')::uuid from o5);
select pg_temp.ok('unpaid for 30 minutes: expired, and no payment can start', (select (public.qr_pay_begin((j ->> 'id')::uuid, repeat('8', 64)) ->> 'status') = 'expired' from o5));
select pg_temp.ok('amount check: a payment for a different amount never marks the order paid',
  (select count(*) = 0 from public.guest_orders g join public.online_payments p on p.id = g.payment_id where g.status = 'paid' and p.amount_paise <> g.total_paise));
select (case when ok then 'PASS ' else 'FAIL ' end) || name || case when ok then '' else ' (' || info || ')' end from results order by n;
select count(*) filter (where ok) || ' passed, ' || count(*) filter (where not ok) || ' failed' from results;

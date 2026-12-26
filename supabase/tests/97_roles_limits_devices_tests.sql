-- Tests for 0022_roles_limits_devices.sql (Phase 1). Fresh database after 00_stubs.sql and every migration (twice).
\set ON_ERROR_STOP on
set client_min_messages = warning;
create temp table results (n serial, name text, ok boolean, info text);
grant all on results to public; grant usage on sequence results_n_seq to public;
create or replace function pg_temp.ok(name text, cond boolean, info text default '') returns void language sql as $$ insert into results(name, ok, info) values (name, coalesce(cond,false), info) $$;
-- Runs one statement as a signed-in user (RLS on). Returns null when allowed, else the error.
create or replace function pg_temp.as_do(u text, q text) returns text language plpgsql as $$
begin
  perform set_config('request.jwt.claims', json_build_object('sub', u, 'aal', 'aal1', 'role', 'authenticated')::text, true);
  execute 'set local role authenticated';
  begin execute q; exception when others then execute 'reset role'; return sqlerrm; end;
  execute 'reset role'; return null;
end $$;
create or replace function pg_temp.as_val(u text, q text) returns jsonb language plpgsql as $$
declare r jsonb;
begin
  perform set_config('request.jwt.claims', json_build_object('sub', u, 'aal', 'aal1', 'role', 'authenticated')::text, true);
  execute 'set local role authenticated';
  begin execute q into r; exception when others then execute 'reset role'; return jsonb_build_object('error', sqlerrm); end;
  execute 'reset role'; return r;
end $$;

-- People: u1 owner of Pro shop B, u2 cashier, u3 auditor, u4 accountant, u5 inventory, u6 kitchen, u8 manager, u9 owner of shop A.
insert into auth.users (id, email, email_confirmed_at) select ('00000000-0000-0000-0000-0000000097' || lpad(i::text, 2, '0'))::uuid, 'p' || i || '@t.in', now() from generate_series(1, 12) i;
create or replace function pg_temp.u(i int) returns text language sql as $$ select '00000000-0000-0000-0000-0000000097' || lpad(i::text, 2, '0') $$;
insert into public.companies (id, name, country_code) values
 ('cccccccc-0000-0000-0000-00000000000a','Basic Shop','IN'), ('cccccccc-0000-0000-0000-00000000000b','Pro Shop','IN'), ('cccccccc-0000-0000-0000-00000000000c','Custom Group','IN');
insert into public.plans (code, name, price_paise_monthly, max_counters) values ('basic','Basic',0,3), ('pro','Pro',0,10), ('custom','Custom',0,999) on conflict (code) do nothing;
-- One plan (owner 26 Dec 2026): the real plans have no login limit. A test-only plan with a 3-login limit proves the
-- limit still works if the KIRO team ever sets one.
update public.plans set max_logins = null, max_outlets = null, features = array['table_qr','bill_qr'];
insert into public.plans (code, name, price_paise_monthly, max_counters, max_logins, max_outlets, features) values ('limit3', 'Test limit', 0, 3, 3, 1, '{}') on conflict (code) do update set max_logins = 3, max_outlets = 1, features = '{}';
insert into public.subscriptions (company_id, plan_code, status, current_period_end, outlets) values
 ('cccccccc-0000-0000-0000-00000000000a','limit3','active', now() + interval '1 year', 1),
 ('cccccccc-0000-0000-0000-00000000000b','pro','active', now() + interval '1 year', 1),
 ('cccccccc-0000-0000-0000-00000000000c','custom','active', now() + interval '1 year', 4);
insert into public.staff (company_id, email, name, role, user_id) values
 ('cccccccc-0000-0000-0000-00000000000b','p1@t.in','Owner B','owner', pg_temp.u(1)::uuid),
 ('cccccccc-0000-0000-0000-00000000000b','p2@t.in','Cashier','cashier', pg_temp.u(2)::uuid),
 ('cccccccc-0000-0000-0000-00000000000b','p3@t.in','Auditor','auditor', pg_temp.u(3)::uuid),
 ('cccccccc-0000-0000-0000-00000000000b','p4@t.in','Accountant','accountant', pg_temp.u(4)::uuid),
 ('cccccccc-0000-0000-0000-00000000000b','p5@t.in','Stock','inventory', pg_temp.u(5)::uuid),
 ('cccccccc-0000-0000-0000-00000000000b','p6@t.in','Kitchen','kitchen', pg_temp.u(6)::uuid),
 ('cccccccc-0000-0000-0000-00000000000b','p8@t.in','Manager','manager', pg_temp.u(8)::uuid),
 ('cccccccc-0000-0000-0000-00000000000a','p9@t.in','Owner A','owner', pg_temp.u(9)::uuid);
create or replace function pg_temp.sid(n text) returns uuid language sql as $$ select id from public.staff where name = n $$;

-- ---------- roles: the five old roles keep what they had ----------
select pg_temp.ok('cashier can add a bill', pg_temp.as_do(pg_temp.u(2), 'insert into public.bills (company_id) values (''cccccccc-0000-0000-0000-00000000000b'')') is null);
select pg_temp.ok('cashier can add a payment', pg_temp.as_do(pg_temp.u(2), 'insert into public.payments (company_id) values (''cccccccc-0000-0000-0000-00000000000b'')') is null);
select pg_temp.ok('cashier can add and change a customer', pg_temp.as_do(pg_temp.u(2), 'insert into public.customers (company_id, name) values (''cccccccc-0000-0000-0000-00000000000b'', ''Asha'')') is null
  and pg_temp.as_do(pg_temp.u(2), 'update public.customers set name = ''Asha K'' where company_id = ''cccccccc-0000-0000-0000-00000000000b''') is null);
select pg_temp.ok('kitchen still adds a bill line (unchanged)', pg_temp.as_do(pg_temp.u(6), 'insert into public.bill_lines (company_id) values (''cccccccc-0000-0000-0000-00000000000b'')') is null);
select pg_temp.ok('cashier still adds an expense and a stock move (unchanged)', pg_temp.as_do(pg_temp.u(2), 'insert into public.expenses (company_id) values (''cccccccc-0000-0000-0000-00000000000b'')') is null
  and pg_temp.as_do(pg_temp.u(2), 'insert into public.stock_movements (company_id) values (''cccccccc-0000-0000-0000-00000000000b'')') is null);
-- ---------- the new roles get only their own work ----------
select pg_temp.ok('MUST REFUSE: auditor adds a bill', pg_temp.as_do(pg_temp.u(3), 'insert into public.bills (company_id) values (''cccccccc-0000-0000-0000-00000000000b'')') is not null);
select pg_temp.ok('MUST REFUSE: auditor adds a payment', pg_temp.as_do(pg_temp.u(3), 'insert into public.payments (company_id) values (''cccccccc-0000-0000-0000-00000000000b'')') is not null);
select pg_temp.ok('MUST REFUSE: auditor adds an expense', pg_temp.as_do(pg_temp.u(3), 'insert into public.expenses (company_id) values (''cccccccc-0000-0000-0000-00000000000b'')') is not null);
select pg_temp.ok('MUST REFUSE: auditor adds a stock move', pg_temp.as_do(pg_temp.u(3), 'insert into public.stock_movements (company_id) values (''cccccccc-0000-0000-0000-00000000000b'')') is not null);
select pg_temp.as_do(pg_temp.u(3), 'update public.customers set name = ''Hacked'' where company_id = ''cccccccc-0000-0000-0000-00000000000b''');
select pg_temp.ok('MUST REFUSE: auditor changes a customer (nothing changed)', (select count(*) from public.customers where name = 'Hacked') = 0);
select pg_temp.as_do(pg_temp.u(2), 'update public.customers set name = ''Asha M'' where company_id = ''cccccccc-0000-0000-0000-00000000000b''');
select pg_temp.ok('…while the cashier''s change of the same customer is saved (the check can tell)', (select count(*) from public.customers where name = 'Asha M') = 1);
select pg_temp.ok('auditor can read the bills', (pg_temp.as_val(pg_temp.u(3), 'select to_jsonb(count(*)) from public.bills') #>> '{}')::int >= 1);
select pg_temp.ok('accountant can add an expense', pg_temp.as_do(pg_temp.u(4), 'insert into public.expenses (company_id) values (''cccccccc-0000-0000-0000-00000000000b'')') is null);
select pg_temp.ok('MUST REFUSE: accountant adds a payment', pg_temp.as_do(pg_temp.u(4), 'insert into public.payments (company_id) values (''cccccccc-0000-0000-0000-00000000000b'')') is not null);
select pg_temp.ok('MUST REFUSE: accountant adds a bill', pg_temp.as_do(pg_temp.u(4), 'insert into public.bills (company_id) values (''cccccccc-0000-0000-0000-00000000000b'')') is not null);
select pg_temp.ok('inventory manager can add a stock move', pg_temp.as_do(pg_temp.u(5), 'insert into public.stock_movements (company_id) values (''cccccccc-0000-0000-0000-00000000000b'')') is null);
select pg_temp.ok('MUST REFUSE: inventory manager adds a payment', pg_temp.as_do(pg_temp.u(5), 'insert into public.payments (company_id) values (''cccccccc-0000-0000-0000-00000000000b'')') is not null);
select pg_temp.ok('MUST REFUSE: someone from another shop adds a bill here', pg_temp.as_do(pg_temp.u(9), 'insert into public.bills (company_id) values (''cccccccc-0000-0000-0000-00000000000b'')') is not null);
select pg_temp.ok('MUST REFUSE: auditor reads the table QR inbox', (pg_temp.as_val(pg_temp.u(3), 'select public.qr_inbox(''cccccccc-0000-0000-0000-00000000000b'')') ->> 'error') like '%not_allowed%');
select pg_temp.ok('cashier reads the table QR inbox', (pg_temp.as_val(pg_temp.u(2), 'select public.qr_inbox(''cccccccc-0000-0000-0000-00000000000b'')') ->> 'error') is null);
select pg_temp.ok('MUST REFUSE: an unknown role name', pg_temp.as_do(pg_temp.u(1), 'insert into public.staff (company_id, email, name, role) values (''cccccccc-0000-0000-0000-00000000000b'', ''x@t.in'', ''X'', ''boss'')') is not null);
select pg_temp.ok('role_can says no for an unknown kind of work', pg_temp.as_val(pg_temp.u(1), 'select to_jsonb(public.role_can(''cccccccc-0000-0000-0000-00000000000b'', ''everything''))') = 'false'::jsonb);
select pg_temp.ok('the owner can give someone a new role', pg_temp.as_do(pg_temp.u(1), 'update public.staff set role = ''auditor'' where name = ''Kitchen''') is null);
select pg_temp.ok('…and the new role is saved', (select role from public.staff where name = 'Kitchen') = 'auditor');
update public.staff set role = 'kitchen' where name = 'Kitchen';

select pg_temp.ok('the real plans (Basic, Pro, Custom codes) have no login limit and include everything', not exists (select 1 from public.plans where code in ('basic','pro','custom') and (max_logins is not null or not features @> array['table_qr','bill_qr'])));
-- ---------- a login limit, when one is set (test plan: 3 logins) ----------
insert into public.staff (company_id, email, name, role) values ('cccccccc-0000-0000-0000-00000000000a','a2@t.in','A Two','cashier'), ('cccccccc-0000-0000-0000-00000000000a','a3@t.in','A Three','waiter');
select pg_temp.ok('a 3-login shop takes its 3 logins', (select count(*) from public.staff where company_id = 'cccccccc-0000-0000-0000-00000000000a' and active) = 3);
do $$ begin
  begin insert into public.staff (company_id, email, name, role) values ('cccccccc-0000-0000-0000-00000000000a','a4@t.in','A Four','kitchen');
    perform pg_temp.ok('MUST REFUSE: a 4th login on a 3-login plan', false, 'was allowed');
  exception when others then perform pg_temp.ok('MUST REFUSE: a 4th login on a 3-login plan', sqlerrm like 'plan_limit:%Test limit%3 logins%', sqlerrm); end;
end $$;
select pg_temp.ok('MUST REFUSE: the owner adds a 4th login through the app too', pg_temp.as_do(pg_temp.u(9), 'insert into public.staff (company_id, email, name, role) values (''cccccccc-0000-0000-0000-00000000000a'', ''a5@t.in'', ''A Five'', ''cashier'')') like 'plan_limit:%');
update public.staff set active = false where name = 'A Three';
select pg_temp.ok('after turning someone off, a new person fits', pg_temp.as_do(pg_temp.u(9), 'insert into public.staff (company_id, email, name, role) values (''cccccccc-0000-0000-0000-00000000000a'', ''a6@t.in'', ''A Six'', ''cashier'')') is null);
select pg_temp.ok('MUST REFUSE: turning someone back on when the plan is full', pg_temp.as_do(pg_temp.u(9), 'update public.staff set active = true where name = ''A Three''') like 'plan_limit:%'
  and not (select active from public.staff where name = 'A Three'));
select pg_temp.ok('changing a name in a full shop still works', pg_temp.as_do(pg_temp.u(9), 'update public.staff set name = ''A Two K'' where name = ''A Two''') is null);
insert into public.staff (company_id, email, name, role) select 'cccccccc-0000-0000-0000-00000000000c', 'c' || i || '@t.in', 'C ' || i, 'cashier' from generate_series(1, 12) i;
update public.staff set user_id = pg_temp.u(10)::uuid, role = 'owner' where name = 'C 1';
select pg_temp.ok('the one KIRO plan has no login limit (12 people)', (select count(*) from public.staff where company_id = 'cccccccc-0000-0000-0000-00000000000c') = 12);
select pg_temp.ok('plan_limits shows the owner the limit and the use', pg_temp.as_val(pg_temp.u(9), 'select public.plan_limits(''cccccccc-0000-0000-0000-00000000000a'')') @> '{"plan":"limit3","max_logins":3,"logins_used":3,"max_outlets":1}'::jsonb);
select pg_temp.ok('outlets follow what the shop paid for (4 outlets)', pg_temp.as_val(pg_temp.u(1), 'select public.plan_limits(''cccccccc-0000-0000-0000-00000000000b'')') ->> 'max_logins' is null
  and (pg_temp.as_val(pg_temp.u(10), 'select public.plan_limits(''cccccccc-0000-0000-0000-00000000000c'')') ->> 'max_outlets')::int = 4);
select pg_temp.ok('MUST REFUSE: plan_limits of another shop', (pg_temp.as_val(pg_temp.u(9), 'select public.plan_limits(''cccccccc-0000-0000-0000-00000000000b'')') ->> 'error') like '%not_allowed%');

-- ---------- devices ----------
select pg_temp.as_do(pg_temp.u(2), 'select public.device_seen(''3.7.0'', ''Counter <iPad>'')');
select pg_temp.ok('a device reports when it was last seen and its app version', (select last_seen_at > now() - interval '1 minute' and app_version = '3.7.0' and device_name = 'Counter iPad' from public.staff where name = 'Cashier'));
update public.staff set last_seen_at = now() - interval '1 minute' where name = 'Cashier';
select pg_temp.as_do(pg_temp.u(2), 'select public.device_seen(''3.7.1'', ''x'')');
select pg_temp.ok('a device reports at most every 5 minutes', (select app_version from public.staff where name = 'Cashier') = '3.7.0');
select pg_temp.ok('the owner sees the shop''s linked devices, and which one is theirs',
  (select count(*) from jsonb_array_elements(pg_temp.as_val(pg_temp.u(1), 'select public.shop_devices(''cccccccc-0000-0000-0000-00000000000b'')') -> 'devices')) = 7
  and (select count(*) from jsonb_array_elements(pg_temp.as_val(pg_temp.u(1), 'select public.shop_devices(''cccccccc-0000-0000-0000-00000000000b'')') -> 'devices') d where (d ->> 'this_device')::boolean) = 1);
select pg_temp.ok('MUST REFUSE: a cashier sees the device list', (pg_temp.as_val(pg_temp.u(2), 'select public.shop_devices(''cccccccc-0000-0000-0000-00000000000b'')') ->> 'error') like '%not_allowed%');
select pg_temp.ok('MUST REFUSE: another shop''s owner sees the device list', (pg_temp.as_val(pg_temp.u(9), 'select public.shop_devices(''cccccccc-0000-0000-0000-00000000000b'')') ->> 'error') like '%not_allowed%');
select pg_temp.ok('MUST REFUSE: a manager unlinks a device', (pg_temp.as_val(pg_temp.u(8), 'select public.owner_unlink_device(''' || pg_temp.sid('Cashier') || ''', ''Lost phone'')') ->> 'error') like '%only the owner%');
select pg_temp.ok('MUST REFUSE: the owner unlinks the phone they are using', (pg_temp.as_val(pg_temp.u(1), 'select public.owner_unlink_device(''' || pg_temp.sid('Owner B') || ''', ''Old phone'')') ->> 'error') like '%you are using%');
select pg_temp.ok('MUST REFUSE: unlink with no reason', (pg_temp.as_val(pg_temp.u(1), 'select public.owner_unlink_device(''' || pg_temp.sid('Cashier') || ''', ''x'')') ->> 'error') like '%reason%');
select pg_temp.ok('MUST REFUSE: another shop''s owner unlinks this shop''s device', (pg_temp.as_val(pg_temp.u(9), 'select public.owner_unlink_device(''' || pg_temp.sid('Cashier') || ''', ''Lost phone'')') ->> 'error') like '%only the owner%');
select pg_temp.ok('the owner unlinks a lost phone', pg_temp.as_val(pg_temp.u(1), 'select public.owner_unlink_device(''' || pg_temp.sid('Cashier') || ''', ''Lost phone'')') = '{"ok":true}'::jsonb);
select pg_temp.ok('…and the phone is no longer linked', (select user_id is null from public.staff where name = 'Cashier'));
select pg_temp.ok('the unlinked phone loses access at once', pg_temp.as_do(pg_temp.u(2), 'insert into public.bills (company_id) values (''cccccccc-0000-0000-0000-00000000000b'')') is not null);
select pg_temp.ok('the activity log says device unlinked, with the reason', exists (select 1 from public.audit_log where company_id = 'cccccccc-0000-0000-0000-00000000000b' and detail like 'Cashier: device unlinked. Reason: Lost phone'));
select pg_temp.ok('the device history shows the unlink', exists (select 1 from jsonb_array_elements(pg_temp.as_val(pg_temp.u(1), 'select public.shop_devices(''cccccccc-0000-0000-0000-00000000000b'')') -> 'history') h where h ->> 'detail' like '%device unlinked%'));
update public.staff set user_id = pg_temp.u(2)::uuid where name = 'Cashier';
select pg_temp.ok('linking a device again is logged as device linked', exists (select 1 from public.audit_log where detail = 'Cashier: device linked'));
select pg_temp.ok('MUST REFUSE: a device name or version too long', (select count(*) from public.staff where char_length(coalesce(device_name,'')) > 60 or char_length(coalesce(app_version,'')) > 20) = 0);


-- ---------- plan features, decided on the server ----------
create or replace function pg_temp.err(q text) returns text language plpgsql as $$ begin execute q; return null; exception when others then return sqlerrm; end $$;
select pg_temp.ok('every real plan includes Table QR and Bill QR', (select bool_and(features @> array['table_qr','bill_qr']) from public.plans where code in ('basic','pro','custom')));
select pg_temp.ok('MUST REFUSE: a shop whose plan lacks it turns on table QR ordering', pg_temp.err($q$insert into public.qr_shops (company_id, enabled, mode) values ('cccccccc-0000-0000-0000-00000000000a', true, 'staff')$q$) like 'plan_feature:%Table QR%Pro%');
select pg_temp.ok('that shop can still save table QR switched off', pg_temp.err($q$insert into public.qr_shops (company_id, enabled, mode) values ('cccccccc-0000-0000-0000-00000000000a', false, 'staff')$q$) is null);
select pg_temp.ok('MUST REFUSE: a bill QR for a shop whose plan lacks it', pg_temp.err($q$insert into public.bill_qrs (company_id, bill_ref, bill_paise, mode, created_by) values ('cccccccc-0000-0000-0000-00000000000a', 'b1', 50000, 'test', '00000000-0000-0000-0000-000000009709')$q$) like 'plan_feature:%Bill QR%');
select pg_temp.ok('a Pro shop makes a bill QR', pg_temp.err($q$insert into public.bill_qrs (company_id, bill_ref, bill_paise, mode, created_by) values ('cccccccc-0000-0000-0000-00000000000b', 'b1', 50000, 'test', '00000000-0000-0000-0000-000000009701')$q$) is null);
select pg_temp.ok('a Pro shop turns on table QR ordering', pg_temp.err($q$insert into public.qr_shops (company_id, enabled, mode) values ('cccccccc-0000-0000-0000-00000000000b', true, 'staff')$q$) is null);
insert into public.qr_tables (company_id, table_id, name, token) values ('cccccccc-0000-0000-0000-00000000000b', 't1', 'T1', public.qr_new_token());
select pg_temp.ok('customers of the Pro shop see the menu', (public.qr_lookup((select token from public.qr_tables where company_id = 'cccccccc-0000-0000-0000-00000000000b')) ->> 'ok')::boolean);
update public.subscriptions set plan_code = 'limit3' where company_id = 'cccccccc-0000-0000-0000-00000000000b';
select pg_temp.ok('after a move to a plan without it, customers are told QR ordering is off (no menu)', public.qr_lookup((select token from public.qr_tables where company_id = 'cccccccc-0000-0000-0000-00000000000b')) @> '{"ok":false,"error":"off"}'::jsonb);
select pg_temp.ok('MUST REFUSE: an order from a table after that move', pg_temp.err($q$insert into public.guest_orders (company_id, qr_table_id, table_id, table_name, lines, total_paise, mode, status, key_hash, idem)
  select company_id, id, table_id, name, '[{"name":"Dosa","qty":1}]', 10000, 'staff', 'placed', repeat('a', 64), 'idem12345' from public.qr_tables where company_id = 'cccccccc-0000-0000-0000-00000000000b'$q$) like 'plan_feature:%');
update public.subscriptions set plan_code = 'pro' where company_id = 'cccccccc-0000-0000-0000-00000000000b';
update public.plans set features = array['table_qr'] where code = 'limit3';
select pg_temp.ok('the KIRO team can add a feature to a plan with no app release', pg_temp.err($q$update public.qr_shops set enabled = true where company_id = 'cccccccc-0000-0000-0000-00000000000a'$q$) is null);
update public.plans set features = '{}' where code = 'limit3';
select pg_temp.ok('plan_limits tells the app the plan''s features', pg_temp.as_val(pg_temp.u(1), 'select public.plan_limits(''cccccccc-0000-0000-0000-00000000000b'')') -> 'features' @> '["table_qr","bill_qr"]'::jsonb);

select n, case when ok then 'PASS' else 'FAIL' end as result, name, info from results order by n;
select count(*) filter (where ok) || ' passed, ' || count(*) filter (where not ok) || ' failed' as summary from results;

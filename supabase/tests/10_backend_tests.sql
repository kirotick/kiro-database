-- Tests for 0007_pos_v2_backend.sql. Run after 00_stubs.sql and the migration (twice).
-- Each line prints PASS or FAIL. Lines marked MUST REFUSE check that a forbidden action fails.
\set ON_ERROR_STOP on
set client_min_messages = warning;
create temp table results (n serial, name text, ok boolean, info text);
grant all on results to public; grant usage on sequence results_n_seq to public;

-- people and shops (made directly, as the database owner would)
insert into auth.users values
 ('00000000-0000-0000-0000-0000000000a1','owner@shopa.in', now(), null),
 ('00000000-0000-0000-0000-0000000000a2','manager@shopa.in', now(), null),
 ('00000000-0000-0000-0000-0000000000a3','cashier@shopa.in', now(), null),
 ('00000000-0000-0000-0000-0000000000a4','captain@shopa.in', now(), null),
 ('00000000-0000-0000-0000-0000000000b1','owner@shopb.in', now(), null),
 ('00000000-0000-0000-0000-0000000000c1','unconfirmed@shopa.in', null, null),
 ('00000000-0000-0000-0000-0000000000d1','admin@kiro.in', now(), null);
insert into public.companies (id, name) values ('aaaaaaaa-0000-0000-0000-000000000001','Shop A'),('bbbbbbbb-0000-0000-0000-000000000001','Shop B');
insert into public.subscriptions (company_id, plan_code, status, current_period_end) values
 ('aaaaaaaa-0000-0000-0000-000000000001','pro','active', now() + interval '300 days'),
 ('bbbbbbbb-0000-0000-0000-000000000001','basic','active', now() + interval '300 days');
insert into public.staff (id, company_id, user_id, email, name, role) values
 ('a0000000-0000-0000-0000-0000000000a1','aaaaaaaa-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000000a1','owner@shopa.in','Asha','owner'),
 ('a0000000-0000-0000-0000-0000000000a2','aaaaaaaa-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000000a2','manager@shopa.in','Manoj','manager'),
 ('a0000000-0000-0000-0000-0000000000a3','aaaaaaaa-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000000a3','cashier@shopa.in','Kavya','cashier'),
 ('a0000000-0000-0000-0000-0000000000a4','aaaaaaaa-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000000a4','captain@shopa.in','Sita','waiter'),
 ('b0000000-0000-0000-0000-0000000000b1','bbbbbbbb-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000000b1','owner@shopb.in','Bala','owner');
insert into public.staff (id, company_id, email, name, role) values
 ('a0000000-0000-0000-0000-0000000000c1','aaaaaaaa-0000-0000-0000-000000000001','unconfirmed@shopa.in','Ravi','cashier');
insert into public.platform_admins values ('00000000-0000-0000-0000-0000000000d1');

create or replace function pg_temp.as_user(u text, aal text default 'aal1') returns void language plpgsql as $$
begin
  perform set_config('request.jwt.claims', json_build_object('sub', u, 'aal', aal, 'role', 'authenticated')::text, false);
end $$;
create or replace function pg_temp.ok(name text, cond boolean, info text default '') returns void language sql as $$ insert into results(name, ok, info) values (name, coalesce(cond,false), info) $$;
-- MUST REFUSE: runs sql as the current role, passes if it raises an error
create or replace function pg_temp.refused(name text, q text) returns void language plpgsql as $$
begin
  begin execute q; exception when others then insert into results(name, ok, info) values (name, true, sqlerrm); return; end;
  insert into results(name, ok, info) values (name, false, 'was allowed');
end $$;
create or replace function pg_temp.rows_changed(q text) returns int language plpgsql as $$ declare n int; begin execute q; get diagnostics n = row_count; return n; end $$;

\set A '''aaaaaaaa-0000-0000-0000-000000000001'''
\set B '''bbbbbbbb-0000-0000-0000-000000000001'''

-- ======== staff roles (C3, H2, H3)
select pg_temp.as_user('00000000-0000-0000-0000-0000000000a2'); set role authenticated;
select pg_temp.refused('MUST REFUSE: manager adds an owner', $q$insert into public.staff (company_id, email, name, role) values ('aaaaaaaa-0000-0000-0000-000000000001','x@y.in','X','owner')$q$);
select pg_temp.refused('MUST REFUSE: manager adds a manager', $q$insert into public.staff (company_id, email, name, role) values ('aaaaaaaa-0000-0000-0000-000000000001','x2@y.in','X','manager')$q$);
select pg_temp.ok('MUST REFUSE: manager demotes the owner (no row changed)', pg_temp.rows_changed($q$update public.staff set role='cashier' where id='a0000000-0000-0000-0000-0000000000a1'$q$) = 0);
select pg_temp.refused('MUST REFUSE: manager promotes a cashier to manager', $q$update public.staff set role='manager' where id='a0000000-0000-0000-0000-0000000000a3'$q$);
select pg_temp.ok('manager adds a cashier', pg_temp.rows_changed($q$insert into public.staff (company_id, email, name, role, app_id) values ('aaaaaaaa-0000-0000-0000-000000000001','new@shopa.in','Nisha','cashier','s-nisha')$q$) = 1);
select pg_temp.refused('MUST REFUSE: anyone sets user_id directly (linking someone else''s login)', $q$update public.staff set user_id='00000000-0000-0000-0000-0000000000b1' where app_id='s-nisha'$q$);
select pg_temp.refused('MUST REFUSE: reading PIN hashes', $q$select pin_hash from public.staff$q$);
select pg_temp.ok('MUST REFUSE: manager of A sees nothing of shop B staff', (select count(*) from public.staff where company_id = 'bbbbbbbb-0000-0000-0000-000000000001') = 0);
reset role;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000a1'); set role authenticated;
select pg_temp.ok('owner makes the manager an owner too', pg_temp.rows_changed($q$update public.staff set role='owner' where id='a0000000-0000-0000-0000-0000000000a2'$q$) = 1);
select pg_temp.ok('owner turns the second owner back to manager', pg_temp.rows_changed($q$update public.staff set role='manager' where id='a0000000-0000-0000-0000-0000000000a2'$q$) = 1);
select pg_temp.refused('MUST REFUSE: the last owner demotes themself (shop would have no owner)', $q$update public.staff set role='manager' where id='a0000000-0000-0000-0000-0000000000a1'$q$);
select pg_temp.refused('MUST REFUSE: the last owner is deleted', $q$delete from public.staff where id='a0000000-0000-0000-0000-0000000000a1'$q$);
select pg_temp.ok('MUST REFUSE: owner of A changes staff of B (no row changed)', pg_temp.rows_changed($q$update public.staff set name='Hacked' where id='b0000000-0000-0000-0000-0000000000b1'$q$) = 0);
select pg_temp.ok('staff changes are in the audit log', (select count(*) from public.audit_log where action in ('Staff added','Staff changed') and company_id = 'aaaaaaaa-0000-0000-0000-000000000001') >= 3);
reset role;

-- ======== C4: unconfirmed email cannot claim a staff place
-- Since 0014 (24 Dec 2026) claim_staff is closed to the API (devices join by KIRO QR). Its rules are still checked here,
-- run as the database owner, because it will reopen for phone OTP.
select pg_temp.as_user('00000000-0000-0000-0000-0000000000c1'); set role authenticated;
select pg_temp.refused('MUST REFUSE: claim_staff through the API (closed in 0014)', $q$select public.claim_staff()$q$);
reset role;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000c1');
select pg_temp.ok('MUST REFUSE: unconfirmed email claims a staff place (0 claimed)', public.claim_staff() = 0);
update auth.users set email_confirmed_at = now() where id = '00000000-0000-0000-0000-0000000000c1';
select pg_temp.ok('after confirming the email, the place is claimed', public.claim_staff() = 1);

-- ======== PINs
select pg_temp.as_user('00000000-0000-0000-0000-0000000000a1'); set role authenticated;
select public.staff_set_pin('a0000000-0000-0000-0000-0000000000a4', '4826');
select pg_temp.refused('MUST REFUSE: PIN with letters', $q$select public.staff_set_pin('a0000000-0000-0000-0000-0000000000a4', '12ab')$q$);
select pg_temp.refused('MUST REFUSE: easy PIN 1234', $q$select public.staff_set_pin('a0000000-0000-0000-0000-0000000000a4', '1234')$q$);
select pg_temp.ok('right PIN is accepted and gives the role', (public.staff_check_pin('a0000000-0000-0000-0000-0000000000a4', '4826') ->> 'role') = 'waiter');
select pg_temp.ok('wrong PIN is refused', (public.staff_check_pin('a0000000-0000-0000-0000-0000000000a4', '0001') ->> 'ok')::boolean = false);
select public.staff_check_pin('a0000000-0000-0000-0000-0000000000a4', '0002');
select public.staff_check_pin('a0000000-0000-0000-0000-0000000000a4', '0003');
select public.staff_check_pin('a0000000-0000-0000-0000-0000000000a4', '0004');
select pg_temp.ok('5th wrong PIN locks for 15 minutes', (public.staff_check_pin('a0000000-0000-0000-0000-0000000000a4', '0005') ->> 'locked_until') is not null);
select pg_temp.ok('MUST REFUSE: right PIN while locked', (public.staff_check_pin('a0000000-0000-0000-0000-0000000000a4', '4826') ->> 'ok')::boolean = false);
reset role;
select pg_temp.ok('PIN is stored as a bcrypt hash, never the digits', (select pin_hash like '$2a$10$%' and pin_hash not like '%4826%' from public.staff where id='a0000000-0000-0000-0000-0000000000a4'));
select pg_temp.as_user('00000000-0000-0000-0000-0000000000b1'); set role authenticated;
select pg_temp.refused('MUST REFUSE: owner of B checks a PIN of shop A', $q$select public.staff_check_pin('a0000000-0000-0000-0000-0000000000a3', '4826')$q$);
select pg_temp.refused('MUST REFUSE: owner of B sets a PIN in shop A', $q$select public.staff_set_pin('a0000000-0000-0000-0000-0000000000a3', '4826')$q$);
reset role;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000a3'); set role authenticated;
select pg_temp.refused('MUST REFUSE: cashier sets the captain''s PIN', $q$select public.staff_set_pin('a0000000-0000-0000-0000-0000000000a4', '5931')$q$);
select public.staff_set_pin('a0000000-0000-0000-0000-0000000000a3', '7395');
select pg_temp.ok('cashier sets their own PIN', true);
reset role;

-- ======== shop data (pos_records)
select pg_temp.as_user('00000000-0000-0000-0000-0000000000a3'); set role authenticated;
select pg_temp.ok('cashier saves a new bill', (public.pos_push(:A::uuid, '[{"kind":"order","id":"o1","data":{"invoiceNo":"A1/2627/000001","total":6800},"base_version":0}]'::jsonb) -> 'applied' -> 0 ->> 'version') = '1');
select pg_temp.ok('cashier updates it from version 1', (public.pos_push(:A::uuid, '[{"kind":"order","id":"o1","data":{"invoiceNo":"A1/2627/000001","total":6800,"status":"paid"},"base_version":1}]'::jsonb) -> 'applied' -> 0 ->> 'version') = '2');
select pg_temp.ok('MUST REFUSE: an old copy (version 1) overwrites newer data: conflict, server copy sent back',
  (select (r -> 'conflicts' -> 0 ->> 'server_version') = '2' and jsonb_array_length(r -> 'applied') = 0
   from (select public.pos_push(:A::uuid, '[{"kind":"order","id":"o1","data":{"invoiceNo":"A1/2627/000001","total":1},"base_version":1}]'::jsonb) r) x));
select pg_temp.ok('MUST REFUSE: changing a bill number', (public.pos_push(:A::uuid, '[{"kind":"order","id":"o1","data":{"invoiceNo":"A1/2627/000099"},"base_version":2}]'::jsonb) -> 'refused' -> 0 ->> 'reason') = 'bill_number_locked');
select pg_temp.ok('MUST REFUSE: deleting a numbered bill', (public.pos_push(:A::uuid, '[{"kind":"order","id":"o1","data":{"invoiceNo":"A1/2627/000001"},"deleted":true,"base_version":2}]'::jsonb) -> 'refused' -> 0 ->> 'reason') = 'bill_number_locked');
-- 0024: refused with a reason (not an error), so the other changes in the same send still save.
select pg_temp.ok('MUST REFUSE: a second device saves the same bill number', (public.pos_push(:A::uuid, '[{"kind":"order","id":"o2","data":{"invoiceNo":"A1/2627/000001"},"base_version":0}]'::jsonb) -> 'refused' -> 0 ->> 'reason') = 'bill_number_taken');
select pg_temp.ok('the second bill with that number was not saved', not exists (select 1 from public.pos_records where kind = 'order' and id = 'o2'));
select pg_temp.ok('MUST REFUSE: cashier changes the menu (role)', (public.pos_push(:A::uuid, '[{"kind":"item","id":"i1","data":{"name":"Idli","pricePaise":4000},"base_version":0}]'::jsonb) -> 'refused' -> 0 ->> 'reason') = 'role');
select pg_temp.ok('activity log entry is added', jsonb_array_length(public.pos_push(:A::uuid, '[{"kind":"audit","id":"a1","data":{"action":"Bill paid"},"base_version":0}]'::jsonb) -> 'applied') = 1);
select pg_temp.ok('MUST REFUSE: changing the activity log', (public.pos_push(:A::uuid, '[{"kind":"audit","id":"a1","data":{"action":"nothing"},"base_version":1}]'::jsonb) -> 'refused' -> 0 ->> 'reason') = 'audit_is_append_only');
select pg_temp.refused('MUST REFUSE: writing a table row directly (only through pos_push)', $q$insert into public.pos_records (company_id, kind, id, data) values ('aaaaaaaa-0000-0000-0000-000000000001','order','x','{}')$q$);
select pg_temp.refused('MUST REFUSE: saving into shop B', $q$select public.pos_push('bbbbbbbb-0000-0000-0000-000000000001', '[{"kind":"order","id":"z","data":{},"base_version":0}]'::jsonb)$q$);
select pg_temp.refused('MUST REFUSE: more than 500 changes at once', $q$select public.pos_push('aaaaaaaa-0000-0000-0000-000000000001', (select jsonb_agg(jsonb_build_object('kind','errlog','id','e'||g,'data','{}'::jsonb)) from generate_series(1,501) g))$q$);
select pg_temp.ok('MUST REFUSE: cashier reads bill history (managers only)', (select count(*) from public.pos_record_history) = 0);
reset role;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000a1'); set role authenticated;
select pg_temp.ok('owner changes the menu', jsonb_array_length(public.pos_push(:A::uuid, '[{"kind":"item","id":"i1","data":{"name":"Idli","pricePaise":4000},"base_version":0}]'::jsonb) -> 'applied') = 1);
select pg_temp.ok('owner sees the earlier version of the bill in history', (select count(*) from public.pos_record_history where kind='order' and id='o1') = 1);
reset role;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000b1'); set role authenticated;
select pg_temp.ok('MUST REFUSE: owner of B reads shop A''s bills (0 rows)', (select count(*) from public.pos_records where company_id = 'aaaaaaaa-0000-0000-0000-000000000001') = 0);
reset role;
set role anon;
select pg_temp.refused('MUST REFUSE: the public key reads bills', $q$select count(*) from public.pos_records$q$);
select pg_temp.refused('MUST REFUSE: the public key saves bills', $q$select public.pos_push('aaaaaaaa-0000-0000-0000-000000000001', '[]'::jsonb)$q$);
reset role;
-- plan ended: read only
update public.subscriptions set status = 'expired', current_period_end = now() - interval '1 day' where company_id = 'bbbbbbbb-0000-0000-0000-000000000001';
select pg_temp.as_user('00000000-0000-0000-0000-0000000000b1'); set role authenticated;
select pg_temp.refused('MUST REFUSE: saving when the plan has ended', $q$select public.pos_push('bbbbbbbb-0000-0000-0000-000000000001', '[{"kind":"order","id":"z","data":{},"base_version":0}]'::jsonb)$q$);
reset role;

-- ======== KIRO admin
select pg_temp.as_user('00000000-0000-0000-0000-0000000000d1', 'aal1'); set role authenticated;
select pg_temp.refused('MUST REFUSE: admin without two-step sign-in lists shops', $q$select * from public.admin_list_shops()$q$);
select pg_temp.ok('MUST REFUSE: admin without two-step sign-in changes a plan (no row changed)', pg_temp.rows_changed($q$update public.subscriptions set plan_code='custom'$q$) = 0);
reset role;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000d1', 'aal2'); set role authenticated;
select pg_temp.ok('admin with two-step sign-in sees both shops with owner email', (select count(*) from public.admin_list_shops() where owner_email in ('owner@shopa.in','owner@shopb.in')) = 2);
select pg_temp.ok('admin sees bill counts, not bills', (select bills_count from public.admin_list_shops() where name='Shop A') = 1);
select pg_temp.ok('MUST REFUSE: admin reads a shop''s bills (0 rows)', (select count(*) from public.pos_records) = 0);
select public.admin_set_plan(:B::uuid, 'custom', 'active', now() + interval '365 days', 3, 'Paid for 2 extra outlets');
select pg_temp.ok('admin moves shop B to Custom with 3 outlets', (select plan_code = 'custom' and outlets = 3 and status = 'active' from public.subscriptions where company_id = 'bbbbbbbb-0000-0000-0000-000000000001'));
select pg_temp.refused('MUST REFUSE: plan change without a reason', $q$select public.admin_set_plan('bbbbbbbb-0000-0000-0000-000000000001', 'pro', 'active', now() + interval '30 days', 1, '')$q$);
select pg_temp.refused('MUST REFUSE: Pro with 3 outlets', $q$select public.admin_set_plan('bbbbbbbb-0000-0000-0000-000000000001', 'pro', 'active', now() + interval '30 days', 3, 'test')$q$);
select pg_temp.ok('admin opens shop A''s error log', (select count(*) from public.admin_shop_errors('aaaaaaaa-0000-0000-0000-000000000001')) = 0);
reset role;
select pg_temp.ok('plan change is in the shop''s audit log with the reason', (select count(*) from public.audit_log where action = 'KIRO admin changed the plan' and detail like '%Reason: Paid for 2 extra outlets%') = 1);
select pg_temp.as_user('00000000-0000-0000-0000-0000000000a1', 'aal2'); set role authenticated;
select pg_temp.refused('MUST REFUSE: a shop owner calls the admin list', $q$select * from public.admin_list_shops()$q$);
select pg_temp.refused('MUST REFUSE: a shop owner changes their own plan', $q$select public.admin_set_plan('aaaaaaaa-0000-0000-0000-000000000001', 'custom', 'active', now() + interval '999 days', 9, 'free')$q$);
select pg_temp.ok('MUST REFUSE: a shop owner edits the subscription row (no row changed)', pg_temp.rows_changed($q$update public.subscriptions set plan_code='custom' where company_id='aaaaaaaa-0000-0000-0000-000000000001'$q$) = 0);
reset role;

select case when ok then 'PASS ' else 'FAIL ' end || name || case when not ok then '  [' || info || ']' else '' end from results order by n;
select count(*) filter (where ok) || ' passed, ' || count(*) filter (where not ok) || ' failed' from results;

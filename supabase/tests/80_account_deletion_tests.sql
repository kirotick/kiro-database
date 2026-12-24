-- Tests for 0016 account deletion (Apple 5.1.1(v), Google Play account deletion). Same people and shops as 30.
-- Each line prints PASS or FAIL. Lines marked MUST REFUSE check that a forbidden action fails.
\set ON_ERROR_STOP on
set client_min_messages = warning;
create temp table results (n serial, name text, ok boolean, info text);
grant all on results to public; grant usage on sequence results_n_seq to public;

insert into auth.users (id, email, email_confirmed_at, last_sign_in_at) values
 ('00000000-0000-0000-0000-0000000000a1','owner@shopa.in', now(), now() - interval '1 hour'),
 ('00000000-0000-0000-0000-0000000000a2','manager@shopa.in', now(), null),
 ('00000000-0000-0000-0000-0000000000a3','cashier@shopa.in', now(), null),
 ('00000000-0000-0000-0000-0000000000b1','owner@shopb.in', now(), now() - interval '2 days'),
 ('00000000-0000-0000-0000-0000000000f1','founder@kiro.in', now(), null),
 ('00000000-0000-0000-0000-0000000000e1','ceo@kiro.in', now(), null),
 ('00000000-0000-0000-0000-0000000000c1','cmo@kiro.in', now(), null),
 ('00000000-0000-0000-0000-0000000000f9','newhire@kiro.in', now(), null);
insert into public.companies (id, name, country_code) values ('aaaaaaaa-0000-0000-0000-000000000001','Shop A','IN'),('bbbbbbbb-0000-0000-0000-000000000001','Shop B','GB');
insert into public.subscriptions (company_id, plan_code, status, current_period_end) values
 ('aaaaaaaa-0000-0000-0000-000000000001','pro','active', now() + interval '300 days'),
 ('bbbbbbbb-0000-0000-0000-000000000001','basic','trial', now() + interval '1 day');
insert into public.staff (id, company_id, user_id, email, name, role) values
 ('a0000000-0000-0000-0000-0000000000a1','aaaaaaaa-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000000a1','owner@shopa.in','Asha','owner'),
 ('a0000000-0000-0000-0000-0000000000a2','aaaaaaaa-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000000a2','manager@shopa.in','Manoj','manager'),
 ('a0000000-0000-0000-0000-0000000000a3','aaaaaaaa-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000000a3','cashier@shopa.in','Kavya','cashier'),
 ('b0000000-0000-0000-0000-0000000000b1','bbbbbbbb-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000000b1','owner@shopb.in','Bala','owner');
update public.staff set pin_hash = extensions.crypt('2580', extensions.gen_salt('bf')) where id = 'a0000000-0000-0000-0000-0000000000a1';
insert into public.platform_admins (user_id, role, name) values
 ('00000000-0000-0000-0000-0000000000f1','founder','Founder'),
 ('00000000-0000-0000-0000-0000000000e1','ceo','CEO'),
 ('00000000-0000-0000-0000-0000000000c1','cmo','CMO');
insert into public.subscription_payments (company_id, payment_gateway, gateway_payment_id, amount_minor, currency_code, paid_at) values
 ('aaaaaaaa-0000-0000-0000-000000000001','razorpay','pay_A1', 2499900, 'INR', now() - interval '3 days');
insert into auth.sessions (user_id) values ('00000000-0000-0000-0000-0000000000a1'),('00000000-0000-0000-0000-0000000000a1');

create or replace function pg_temp.as_user(u text, aal text default 'aal2') returns void language plpgsql as $$
begin perform set_config('request.jwt.claims', json_build_object('sub', u, 'aal', aal, 'role', 'authenticated')::text, false); end $$;
create or replace function pg_temp.ok(name text, cond boolean, info text default '') returns void language sql as $$ insert into results(name, ok, info) values (name, coalesce(cond,false), info) $$;
create or replace function pg_temp.refused(name text, q text) returns void language plpgsql as $$
begin begin execute q; insert into results(name, ok, info) values (name, false, 'was allowed');
exception when others then insert into results(name, ok, info) values (name, true, sqlerrm); end; end $$;
insert into auth.users (id, email) values ('00000000-0000-0000-0000-0000000000a9', null);
insert into public.staff (id, company_id, user_id, name, role, mobile) values
 ('a0000000-0000-0000-0000-0000000000a9','aaaaaaaa-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000000a9','Device till','cashier','9800000009');
insert into auth.sessions (user_id) values ('00000000-0000-0000-0000-0000000000a3');

-- ===== from the app: a cashier deletes their own sign-in (done at once)
select pg_temp.as_user('00000000-0000-0000-0000-0000000000a3', 'aal1'); set role authenticated;
create temp table r1 as select public.request_account_deletion('left the job') j;
select pg_temp.ok('cashier: own sign-in deleted at once', (select j ->> 'status' from r1) = 'done' and (select j ->> 'scope' from r1) = 'person');
reset role;
select pg_temp.ok('cashier: sign-in gone, sessions gone, name kept on the team list',
  not exists (select 1 from auth.users where id = '00000000-0000-0000-0000-0000000000a3')
  and not exists (select 1 from auth.sessions where user_id = '00000000-0000-0000-0000-0000000000a3')
  and exists (select 1 from public.staff where id = 'a0000000-0000-0000-0000-0000000000a3' and user_id is null));
select pg_temp.ok('cashier: request kept as done, without the person id', exists (select 1 from public.account_deletion_requests where status = 'done' and scope = 'person' and user_id is null));
select pg_temp.ok('cashier: audit log says so', exists (select 1 from public.audit_log where action = 'Account deletion asked' and company_id = 'aaaaaaaa-0000-0000-0000-000000000001'));

-- ===== from the app: the owner asks to delete the shop (KIRO finishes within 30 days)
select pg_temp.as_user('00000000-0000-0000-0000-0000000000a1', 'aal1'); set role authenticated;
create temp table r2 as select public.request_account_deletion('closing the shop') j;
select pg_temp.ok('owner: request received for the whole shop, due in 30 days', (select j ->> 'scope' from r2) = 'shop' and (select j ->> 'status' from r2) = 'received'
  and (select (j ->> 'due_by')::timestamptz from r2) between now() + interval '29 days' and now() + interval '31 days');
select pg_temp.ok('owner: asking twice gives the same request (no duplicates)', (public.request_account_deletion() ->> 'id') = (select j ->> 'id' from r2));
select pg_temp.refused('MUST REFUSE: owner reads the requests table', $q$ select * from public.account_deletion_requests $q$);
select pg_temp.refused('MUST REFUSE: owner lists requests in the portal', $q$ select * from public.admin_deletion_requests() $q$);
select pg_temp.refused('MUST REFUSE: owner finishes their own deletion (skipping KIRO checks)', $q$ select public.admin_finish_deletion((select '00000000-0000-0000-0000-000000000000'::uuid), 'delete', 'self') $q$);
reset role;
select pg_temp.ok('owner: shop still there until KIRO finishes', exists (select 1 from public.companies where id = 'aaaaaaaa-0000-0000-0000-000000000001'));

-- ===== public web page
set role anon; select set_config('request.jwt.claims', '{"role":"anon"}', false);
select pg_temp.ok('web: request by mobile number is accepted with a reference', (public.web_request_account_deletion('+91 98765 43210', 'KR-IN-00002', 'please delete') ->> 'ok') = 'true');
select pg_temp.ok('web: unknown email gets the same answer (does not reveal who uses KIRO)', (public.web_request_account_deletion('nobody@example.com') ->> 'ok') = 'true');
select pg_temp.refused('MUST REFUSE: web request without a real email or mobile', $q$ select public.web_request_account_deletion('hello') $q$);
select pg_temp.refused('MUST REFUSE: web request with a bad shop number', $q$ select public.web_request_account_deletion('x@example.com', 'SHOP1') $q$);
select public.web_request_account_deletion('spam@example.com'); select public.web_request_account_deletion('spam@example.com'); select public.web_request_account_deletion('spam@example.com');
select pg_temp.refused('MUST REFUSE: 4th request from the same contact in a day', $q$ select public.web_request_account_deletion('spam@example.com') $q$);
select pg_temp.refused('MUST REFUSE: anon reads the requests', $q$ select * from public.account_deletion_requests $q$);
select pg_temp.refused('MUST REFUSE: anon uses the app request', $q$ select public.request_account_deletion() $q$);
select pg_temp.refused('MUST REFUSE: anon finishes a deletion', $q$ select public.admin_finish_deletion(gen_random_uuid(), 'delete', 'xxx') $q$);
reset role;
select pg_temp.ok('web: mobile stored as 10 digits', exists (select 1 from public.account_deletion_requests where contact = '9876543210' and shop_no = 'KR-IN-00002'));

-- ===== KIRO team
select pg_temp.as_user('00000000-0000-0000-0000-0000000000c1'); set role authenticated;
select pg_temp.refused('MUST REFUSE: CMO lists deletion requests', $q$ select * from public.admin_deletion_requests() $q$);
select pg_temp.as_user('00000000-0000-0000-0000-0000000000f1', 'aal1');
select pg_temp.refused('MUST REFUSE: founder without two-step sign-in', $q$ select * from public.admin_deletion_requests() $q$);
select pg_temp.as_user('00000000-0000-0000-0000-0000000000e1');
select pg_temp.ok('CEO: sees the open requests (owner + web)', (select count(*) from public.admin_deletion_requests()) >= 3);
select pg_temp.ok('CEO: owner request shows shop and owner email', exists (select 1 from public.admin_deletion_requests() where scope = 'shop' and shop_name = 'Shop A' and who = 'owner@shopa.in'));
select pg_temp.refused('MUST REFUSE: finish without a reason', $q$ select public.admin_finish_deletion((select id from public.admin_deletion_requests() where scope = 'shop'), 'delete', '') $q$);
select pg_temp.refused('MUST REFUSE: web request with no shop chosen cannot delete anything', $q$ select public.admin_finish_deletion((select id from public.admin_deletion_requests() where contact = 'nobody@example.com'), 'delete', 'checked') $q$);
select pg_temp.ok('CEO: reject a web request; contact details cleared', (public.admin_finish_deletion((select id from public.admin_deletion_requests() where contact = 'nobody@example.com'), 'reject', 'no such account') ->> 'status') = 'rejected');
create temp table d1 as select public.admin_finish_deletion((select id from public.admin_deletion_requests() where scope = 'shop'), 'delete', 'owner confirmed by phone') j;
select pg_temp.ok('CEO: owner request finished: shop deleted with 3 sign-ins (owner, manager, device)', (select j ->> 'status' from d1) = 'done' and (select (j ->> 'sign_ins_deleted')::int from d1) = 3, (select j::text from d1));
select pg_temp.refused('MUST REFUSE: finishing the same request twice', $q$ select public.admin_finish_deletion((select id from public.account_deletion_requests where note like 'Deleted shop%' limit 1), 'delete', 'again') $q$);
reset role;
select pg_temp.ok('shop A and all its rows are gone', not exists (select 1 from public.companies where id = 'aaaaaaaa-0000-0000-0000-000000000001')
  and not exists (select 1 from public.staff where company_id = 'aaaaaaaa-0000-0000-0000-000000000001')
  and not exists (select 1 from public.subscriptions where company_id = 'aaaaaaaa-0000-0000-0000-000000000001')
  and not exists (select 1 from public.audit_log where company_id = 'aaaaaaaa-0000-0000-0000-000000000001'));
select pg_temp.ok('their sign-ins are gone', not exists (select 1 from auth.users where id in ('00000000-0000-0000-0000-0000000000a1','00000000-0000-0000-0000-0000000000a2','00000000-0000-0000-0000-0000000000a9')));
select pg_temp.ok('other shop untouched', exists (select 1 from public.companies where id = 'bbbbbbbb-0000-0000-0000-000000000001') and exists (select 1 from auth.users where id = '00000000-0000-0000-0000-0000000000b1'));
select pg_temp.ok('KIRO team accounts untouched', (select count(*) from public.platform_admins) = 3);
select pg_temp.ok('finished request keeps no contact, person or reason', not exists (select 1 from public.account_deletion_requests where status <> 'received' and (contact is not null or user_id is not null or reason is not null)));
select pg_temp.ok('portal log has the deletion', exists (select 1 from public.platform_admin_audit where action = 'deleted account data'));
select pg_temp.as_user('00000000-0000-0000-0000-0000000000f1'); set role authenticated;
select pg_temp.refused('MUST REFUSE: KIRO founder deletes own account from the app', $q$ select public.request_account_deletion() $q$);
reset role;

select format('%s %s  %s', case when ok then 'PASS' else 'FAIL' end, name, case when ok then '' else info end) from results order by n;
select format(' %s passed, %s failed', count(*) filter (where ok), count(*) filter (where not ok)) from results;

-- Tests for 0011_founder_portal.sql. Run after 00_stubs.sql and every migration (twice).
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

-- ---------------------------------------------------------------- founder
select pg_temp.as_user('00000000-0000-0000-0000-0000000000f1'); set role authenticated;
select pg_temp.ok('founder: admin_me says founder', (public.admin_me() ->> 'role') = 'founder');
select pg_temp.ok('founder: overview counts 2 shops, 1 paying, 1 trial ending in 48h',
  (public.admin_overview() ->> 'shops')::int = 2 and (public.admin_overview() ->> 'paying_shops')::int = 1 and (public.admin_overview() ->> 'trials_ending_48h')::int = 1);
select pg_temp.ok('founder: overview has plan revenue ₹24,999 (in paise)', (public.admin_overview() -> 'plan_revenue' -> 0 ->> 'all')::bigint = 2499900);
select pg_temp.ok('founder: 30 days of sign-ups', jsonb_array_length(public.admin_overview() -> 'signups_30d') = 30);
select pg_temp.ok('founder: plan payments list', (select count(*) from public.admin_plan_payments(50, 0)) = 1);
select pg_temp.ok('founder: accounts list shows owners and managers only (3), never cashiers', (select count(*) from public.admin_accounts('')) = 3);
select pg_temp.ok('founder: search by shop name', (select count(*) from public.admin_accounts('shop b')) = 1);
select pg_temp.ok('accounts give no password or PIN column', not exists (
  select 1 from pg_proc p, unnest(p.proargnames) a where p.proname = 'admin_accounts' and (a ilike '%pass%' or a ilike '%pin%' or a ilike '%hash%')));
select pg_temp.ok('viewing accounts is in the portal log', exists (select 1 from public.admin_portal_log(50) where action = 'viewed accounts'));
select public.admin_account_action('00000000-0000-0000-0000-0000000000a1','sign_out','owner lost phone');
select pg_temp.ok('founder: sign out everywhere ran', true);
reset role;
select pg_temp.ok('… all of that owner''s sessions are gone', (select count(*) from auth.sessions where user_id = '00000000-0000-0000-0000-0000000000a1') = 0);
select pg_temp.as_user('00000000-0000-0000-0000-0000000000f1'); set role authenticated;
select public.admin_account_action('00000000-0000-0000-0000-0000000000b1','lock','unpaid, reported fraud');
select pg_temp.ok('founder: lock an account shows locked', (select locked from public.admin_accounts('owner@shopb')) );
reset role;
select pg_temp.ok('… the lock is in that shop''s audit log', exists (select 1 from public.audit_log where company_id = 'bbbbbbbb-0000-0000-0000-000000000001' and action = 'KIRO locked an account'));
select pg_temp.as_user('00000000-0000-0000-0000-0000000000f1'); set role authenticated;
select public.admin_account_action('00000000-0000-0000-0000-0000000000b1','unlock','paid now');
select pg_temp.ok('founder: unlock', not (select locked from public.admin_accounts('owner@shopb')));
select pg_temp.ok('founder: password reset returns the email to send the link to', public.admin_password_reset('00000000-0000-0000-0000-0000000000a1','owner forgot it') = 'owner@shopa.in');
select pg_temp.refused('MUST REFUSE: action without a reason', $q$select public.admin_account_action('00000000-0000-0000-0000-0000000000a1','lock','')$q$);
select pg_temp.refused('MUST REFUSE: unknown action (e.g. read password)', $q$select public.admin_account_action('00000000-0000-0000-0000-0000000000a1','show_password','x y z')$q$);
select pg_temp.refused('MUST REFUSE: locking a KIRO team member from Accounts', $q$select public.admin_account_action('00000000-0000-0000-0000-0000000000e1','lock','test lock')$q$);
select pg_temp.refused('MUST REFUSE: reading staff PIN hashes directly', $q$select pin_hash from public.staff$q$);
select pg_temp.refused('MUST REFUSE: reading passwords from auth.users', $q$select encrypted_password from auth.users$q$);
select public.admin_set_team('newhire@kiro.in','cmo','Priya');
select pg_temp.ok('founder: adds a CMO by email', (select role from public.admin_team() where email = 'newhire@kiro.in') = 'cmo');
select public.admin_set_team('newhire@kiro.in','ceo','Priya');
select pg_temp.ok('founder: changes the role', (select role from public.admin_team() where email = 'newhire@kiro.in') = 'ceo');
select pg_temp.refused('MUST REFUSE: adding a shop owner''s email to the team', $q$select public.admin_set_team('owner@shopa.in','cmo','Asha')$q$);
select pg_temp.refused('MUST REFUSE: email with no KIRO login', $q$select public.admin_set_team('nobody@kiro.in','cmo','X')$q$);
select pg_temp.refused('MUST REFUSE: founder removes themselves', $q$select public.admin_remove_team('00000000-0000-0000-0000-0000000000f1')$q$);
select pg_temp.refused('MUST REFUSE: demoting the only founder', $q$select public.admin_set_team('founder@kiro.in','ceo','Founder')$q$);
select public.admin_remove_team('00000000-0000-0000-0000-0000000000f9');
select pg_temp.ok('founder: removes a team member', not exists (select 1 from public.admin_team() where email = 'newhire@kiro.in'));
select public.admin_set_plan_logged('bbbbbbbb-0000-0000-0000-000000000001','basic','active', now() + interval '365 days', 1, 'paid by bank transfer');
select pg_temp.ok('founder: plan change goes in the portal log', exists (select 1 from public.admin_portal_log(50) where action = 'plan changed'));
select pg_temp.ok('portal log lists every action', (select count(*) from public.admin_portal_log(200)) >= 8);
reset role;

-- ---------------------------------------------------------------- founder without the authenticator code
select pg_temp.as_user('00000000-0000-0000-0000-0000000000f1', 'aal1'); set role authenticated;
select pg_temp.refused('MUST REFUSE: founder without two-step sign-in (overview)', $q$select public.admin_overview()$q$);
select pg_temp.refused('MUST REFUSE: founder without two-step sign-in (accounts)', $q$select * from public.admin_accounts('')$q$);
select pg_temp.ok('MUST REFUSE: founder without two-step sign-in reads no staff emails directly', (select count(*) from public.staff) = 0);
select pg_temp.ok('MUST REFUSE: founder without two-step sign-in changes no plan directly', (select count(*) from public.subscriptions) = 0);
reset role;

-- ---------------------------------------------------------------- CEO
select pg_temp.as_user('00000000-0000-0000-0000-0000000000e1'); set role authenticated;
select pg_temp.ok('CEO: sees money', jsonb_array_length(public.admin_overview() -> 'plan_revenue') = 1);
select pg_temp.ok('CEO: sees payments and accounts', (select count(*) from public.admin_plan_payments(50, 0)) = 1 and (select count(*) from public.admin_accounts('')) = 3);
select public.admin_account_action('00000000-0000-0000-0000-0000000000a2','sign_out','left the job');
select pg_temp.refused('MUST REFUSE: CEO manages the team', $q$select * from public.admin_team()$q$);
select pg_temp.refused('MUST REFUSE: CEO reads the portal log', $q$select * from public.admin_portal_log(10)$q$);
select pg_temp.refused('MUST REFUSE: CEO reads the portal log table directly', $q$select * from public.platform_admin_audit$q$);
reset role;
select pg_temp.ok('CEO: can sign an owner out (logged as CEO)', exists (select 1 from public.platform_admin_audit where action = 'account sign_out' and actor_role = 'ceo'));

-- ---------------------------------------------------------------- CMO
select pg_temp.as_user('00000000-0000-0000-0000-0000000000c1'); set role authenticated;
select pg_temp.ok('CMO: sees growth numbers', (public.admin_overview() ->> 'shops')::int = 2 and (public.admin_overview() -> 'by_country') ? 'GB');
select pg_temp.ok('CMO: no money in the overview', not (public.admin_overview() ? 'plan_revenue') and not (public.admin_overview() ? 'online_payments_30d'));
select pg_temp.ok('CMO: sees shops but no owner emails', (select count(*) from public.admin_list_shops()) = 2 and (select count(*) from public.admin_list_shops() where owner_email is not null) = 0);
select pg_temp.refused('MUST REFUSE: CMO reads plan payments', $q$select * from public.admin_plan_payments(10, 0)$q$);
select pg_temp.refused('MUST REFUSE: CMO reads accounts', $q$select * from public.admin_accounts('')$q$);
select pg_temp.refused('MUST REFUSE: CMO locks an account', $q$select public.admin_account_action('00000000-0000-0000-0000-0000000000a1','lock','marketing')$q$);
select pg_temp.refused('MUST REFUSE: CMO changes a plan', $q$select public.admin_set_plan_logged('aaaaaaaa-0000-0000-0000-000000000001','basic','active', now() + interval '1 day', 1, 'test')$q$);
select pg_temp.ok('MUST REFUSE: CMO reads staff emails directly (0 rows)', (select count(*) from public.staff) = 0);
select pg_temp.ok('MUST REFUSE: CMO edits a plan directly (0 rows)', (select count(*) from public.subscriptions) = 0);
reset role;

-- ---------------------------------------------------------------- a shop owner
select pg_temp.as_user('00000000-0000-0000-0000-0000000000a1'); set role authenticated;
select pg_temp.refused('MUST REFUSE: shop owner opens the portal', $q$select public.admin_overview()$q$);
select pg_temp.refused('MUST REFUSE: shop owner adds themselves to the team', $q$select public.admin_set_team('owner@shopa.in','founder','Me')$q$);
select pg_temp.refused('MUST REFUSE: shop owner writes the portal log', $q$insert into public.platform_admin_audit (actor, actor_role, action) values (auth.uid(), 'founder', 'fake')$q$);
select pg_temp.refused('MUST REFUSE: shop owner calls the hidden log writer', $q$select public.portal_log('fake','x','y')$q$);
reset role;
set role anon;
select pg_temp.refused('MUST REFUSE: public key opens the portal', $q$select public.admin_overview()$q$);
reset role;


-- ---------------------------------------------------------------- subscriptions by hand
select pg_temp.as_user('00000000-0000-0000-0000-0000000000f1'); set role authenticated;
select public.admin_subscription_action('bbbbbbbb-0000-0000-0000-000000000001','stop','did not renew');
select pg_temp.ok('stop: plan ends now (expired)', (select status from public.admin_list_shops() where name = 'Shop B') = 'expired');
select pg_temp.refused('MUST REFUSE: resume when the paid time has run out', $q$select public.admin_subscription_action('bbbbbbbb-0000-0000-0000-000000000001','resume','paid?')$q$);
select pg_temp.refused('MUST REFUSE: mark paid with no amount', $q$select public.admin_subscription_action('bbbbbbbb-0000-0000-0000-000000000001','mark_paid','renewal', 0, 'GBP', 'BANK-778')$q$);
select pg_temp.refused('MUST REFUSE: mark paid with no reference', $q$select public.admin_subscription_action('bbbbbbbb-0000-0000-0000-000000000001','mark_paid','renewal', 22900, 'GBP', '')$q$);
select public.admin_subscription_action('bbbbbbbb-0000-0000-0000-000000000001','mark_paid','yearly renewal', 22900, 'gbp', 'BANK-778');
select pg_temp.ok('mark paid: active for one year from today', (select status = 'active' and current_period_end between now() + interval '364 days' and now() + interval '366 days' from public.admin_list_shops() where name = 'Shop B'));
select pg_temp.ok('mark paid: the payment shows in payments (GBP 229.00)', exists (select 1 from public.admin_plan_payments(50, 0) where shop = 'Shop B' and amount_minor = 22900 and currency_code = 'GBP' and payment_gateway = 'manual'));
select pg_temp.refused('MUST REFUSE: the same payment reference twice', $q$select public.admin_subscription_action('bbbbbbbb-0000-0000-0000-000000000001','mark_paid','again', 22900, 'GBP', 'BANK-778')$q$);
select public.admin_subscription_action('aaaaaaaa-0000-0000-0000-000000000001','mark_paid','early renewal', 2499900, 'INR', 'UPI-4471');
select pg_temp.ok('mark paid early: the year is added after the current end (no lost days)', (select current_period_end > now() + interval '660 days' from public.admin_list_shops() where name = 'Shop A'));
reset role;
select pg_temp.ok('payment and plan change are in the shop''s audit log', (select count(*) from public.audit_log where company_id = 'bbbbbbbb-0000-0000-0000-000000000001' and action in ('KIRO stopped the plan','KIRO recorded a payment')) = 2);
select pg_temp.as_user('00000000-0000-0000-0000-0000000000c1'); set role authenticated;
select pg_temp.refused('MUST REFUSE: CMO stops a subscription', $q$select public.admin_subscription_action('aaaaaaaa-0000-0000-0000-000000000001','stop','marketing test')$q$);
reset role;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000a1'); set role authenticated;
select pg_temp.refused('MUST REFUSE: a shop owner marks their own plan paid', $q$select public.admin_subscription_action('aaaaaaaa-0000-0000-0000-000000000001','mark_paid','me', 100, 'INR', 'FAKE-1')$q$);
reset role;

select (case when ok then 'PASS ' else 'FAIL ' end) || name || case when ok then '' else ' (' || info || ')' end from results order by n;
select count(*) filter (where ok) || ' passed, ' || count(*) filter (where not ok) || ' failed' from results;

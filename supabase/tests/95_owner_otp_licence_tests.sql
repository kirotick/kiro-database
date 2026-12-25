-- Tests for 0019_owner_otp_licence.sql. Fresh database after 00_stubs.sql and every migration (twice).
\set ON_ERROR_STOP on
set client_min_messages = warning;
create temp table results (n serial, name text, ok boolean, info text);
grant all on results to public; grant usage on sequence results_n_seq to public;
create or replace function pg_temp.as_user(u text, anon boolean default false) returns void language plpgsql as $$
begin perform set_config('request.jwt.claims', json_build_object('sub', u, 'aal', 'aal1', 'role', 'authenticated', 'is_anonymous', anon)::text, false); end $$;
create or replace function pg_temp.ok(name text, cond boolean, info text default '') returns void language sql as $$ insert into results(name, ok, info) values (name, coalesce(cond,false), info) $$;
create or replace function pg_temp.refused(name text, q text) returns void language plpgsql as $$
begin begin execute q; insert into results(name, ok, info) values (name, false, 'was allowed');
exception when others then insert into results(name, ok, info) values (name, true, sqlerrm); end; end $$;
create or replace function pg_temp.claim(u text, lic text, anon boolean default false) returns jsonb language plpgsql as $$
declare r jsonb; begin perform pg_temp.as_user(u, anon); set local role authenticated; r := public.claim_licence(lic); reset role; return r; end $$;

-- people: owner by mobile (OTP on phone), owner by email, a stranger, a KIRO founder, an anonymous QR device
insert into auth.users (id, email, email_confirmed_at, phone, phone_confirmed_at, is_anonymous) values
 ('00000000-0000-0000-0000-00000000aa01', null, null, '919876500001', now(), false),        -- Meena, mobile OTP
 ('00000000-0000-0000-0000-00000000aa02', 'ravi@cafe.in', now(), null, null, false),        -- Ravi, email OTP
 ('00000000-0000-0000-0000-00000000aa03', 'thief@x.in', now(), '919999900000', now(), false), -- stranger with a leaked licence
 ('00000000-0000-0000-0000-00000000aa04', 'founder@kiro.in', now(), '919876500004', now(), false),
 ('00000000-0000-0000-0000-00000000aa05', null, null, null, null, true),                     -- QR device (anonymous)
 ('00000000-0000-0000-0000-00000000aa06', 'notyet@x.in', null, null, null, false),           -- email never confirmed
 ('00000000-0000-0000-0000-00000000aa07', 'second@shop.in', now(), null, null, false),       -- owns another shop
 ('00000000-0000-0000-0000-00000000aa08', 'qr@cafe.in', now(), null, null, false),           -- QR owner moving to OTP
 ('00000000-0000-0000-0000-00000000aa09', 'paid@cafe.in', now(), null, null, false);         -- paid shop owner
insert into public.platform_admins (user_id, role, name) values ('00000000-0000-0000-0000-00000000aa04','founder','F');

-- shops made by KIRO (as admin_create_shop does): trial ending in 3 days from creation
insert into public.companies (id, name, country_code) values
 ('bbbbbbbb-0000-0000-0000-000000000001','Meena Dosa','IN'), ('bbbbbbbb-0000-0000-0000-000000000002','Ravi Cafe','IN'),
 ('bbbbbbbb-0000-0000-0000-000000000003','QR Shop','IN'), ('bbbbbbbb-0000-0000-0000-000000000004','Paid Shop','IN'),
 ('bbbbbbbb-0000-0000-0000-000000000005','Other Shop','IN');
insert into public.subscriptions (company_id, plan_code, status, current_period_end, trial_ends_at)
select id, 'pro', case when name = 'Paid Shop' then 'active' else 'trial' end,
       case when name = 'Paid Shop' then now() + interval '1 year' else now() - interval '1 hour' end,
       case when name = 'Paid Shop' then null else now() - interval '1 hour' end
from public.companies where id::text like 'bbbbbbbb-%';
insert into public.staff (company_id, mobile, email, name, role) values
 ('bbbbbbbb-0000-0000-0000-000000000001','9876500001',null,'Meena','owner'),
 ('bbbbbbbb-0000-0000-0000-000000000002',null,'Ravi@Cafe.in','Ravi','owner'),
 ('bbbbbbbb-0000-0000-0000-000000000003',null,'qr@cafe.in','QR Owner','owner'),
 ('bbbbbbbb-0000-0000-0000-000000000004',null,'paid@cafe.in','Paid Owner','owner'),
 ('bbbbbbbb-0000-0000-0000-000000000005',null,'second@shop.in','Second','owner');
-- QR Shop: its owner already joined with an anonymous QR device
update public.staff set user_id = '00000000-0000-0000-0000-00000000aa05' where company_id = 'bbbbbbbb-0000-0000-0000-000000000003';
update public.companies set activated_at = now() - interval '1 day' where id = 'bbbbbbbb-0000-0000-0000-000000000003';
update public.staff set user_id = '00000000-0000-0000-0000-00000000aa07' where company_id = 'bbbbbbbb-0000-0000-0000-000000000005';
create temp table lic as select name, licence_no as l from public.companies where id::text like 'bbbbbbbb-%';
grant select on lic to public;
create or replace function pg_temp.l(n text) returns text language sql as $$ select l from lic where name = n $$;

-- must refuse
select pg_temp.ok('MUST REFUSE: anonymous QR device cannot claim', (pg_temp.claim('00000000-0000-0000-0000-00000000aa05', pg_temp.l('Meena Dosa'), true) ->> 'error') like 'need_otp:%');
select pg_temp.ok('MUST REFUSE: email never confirmed', (pg_temp.claim('00000000-0000-0000-0000-00000000aa06', pg_temp.l('Meena Dosa')) ->> 'error') like 'need_otp:%');
select pg_temp.ok('MUST REFUSE: KIRO founder cannot own a shop', (pg_temp.claim('00000000-0000-0000-0000-00000000aa04', pg_temp.l('Meena Dosa')) ->> 'error') like 'not_allowed:%');
select pg_temp.ok('MUST REFUSE: stranger with the right licence but another mobile/email', (pg_temp.claim('00000000-0000-0000-0000-00000000aa03', pg_temp.l('Meena Dosa')) ->> 'error') like 'wrong_login:%');
select pg_temp.ok('…and the shop is still not claimed', (select user_id is null from public.staff where company_id='bbbbbbbb-0000-0000-0000-000000000001'));
select pg_temp.ok('MUST REFUSE: made-up licence', (pg_temp.claim('00000000-0000-0000-0000-00000000aa01', 'ABCD-EFGH-JKLM-NPQR') ->> 'error') like 'bad_licence:%not found%');
select pg_temp.ok('MUST REFUSE: badly typed licence', (pg_temp.claim('00000000-0000-0000-0000-00000000aa01', 'hello') ->> 'error') like 'bad_licence:%16%');
select pg_temp.ok('MUST REFUSE: login that already owns another shop', (pg_temp.claim('00000000-0000-0000-0000-00000000aa07', pg_temp.l('Ravi Cafe')) ->> 'error') ~ '^(wrong_login|already_linked):');
select set_config('request.jwt.claims', '', false); set role authenticated;
select pg_temp.refused('MUST REFUSE: not signed in', $q$select public.claim_licence('x')$q$);
reset role;

-- mobile OTP owner claims, typed lower case with spaces instead of dashes
select pg_temp.ok('owner with mobile OTP claims (any case, spaces ok)',
  (pg_temp.claim('00000000-0000-0000-0000-00000000aa01', lower(replace(pg_temp.l('Meena Dosa'), '-', ' '))) ->> 'ok')::boolean,
  pg_temp.claim('00000000-0000-0000-0000-00000000aa01', pg_temp.l('Meena Dosa'))::text);
select pg_temp.ok('shop linked to that login as owner', (select user_id = '00000000-0000-0000-0000-00000000aa01' and role = 'owner' from public.staff where company_id='bbbbbbbb-0000-0000-0000-000000000001'));
select pg_temp.ok('3-day trial starts now (ends in 71-73 hours)', (select current_period_end between now() + interval '71 hours' and now() + interval '73 hours' and trial_ends_at = current_period_end from public.subscriptions where company_id='bbbbbbbb-0000-0000-0000-000000000001'));
select pg_temp.ok('activation time saved', (select activated_at is not null from public.companies where id='bbbbbbbb-0000-0000-0000-000000000001'));
update public.subscriptions set current_period_end = now() + interval '5 hours' where company_id='bbbbbbbb-0000-0000-0000-000000000001';
select pg_temp.ok('same owner again (second phone): opens, no error', (pg_temp.claim('00000000-0000-0000-0000-00000000aa01', pg_temp.l('Meena Dosa')) ->> 'again')::boolean);
select pg_temp.ok('…and the trial is NOT reset again', (select current_period_end < now() + interval '6 hours' from public.subscriptions where company_id='bbbbbbbb-0000-0000-0000-000000000001'));
select pg_temp.ok('MUST REFUSE: someone else claims an already-claimed shop', (pg_temp.claim('00000000-0000-0000-0000-00000000aa03', pg_temp.l('Meena Dosa')) ->> 'error') ~ '^(wrong_login|already_claimed):');
select pg_temp.ok('my_shop now returns the shop for the OTP owner', (select (public.my_shop() -> 'company' ->> 'name') from (select pg_temp.as_user('00000000-0000-0000-0000-00000000aa01')) x) = 'Meena Dosa');

-- email OTP owner (email typed with capitals by KIRO)
select pg_temp.ok('owner with email OTP claims (email case ignored)', (pg_temp.claim('00000000-0000-0000-0000-00000000aa02', pg_temp.l('Ravi Cafe')) ->> 'ok')::boolean);

-- QR owner moves to OTP: allowed, trial not reset
create temp table qrend as select current_period_end e from public.subscriptions where company_id='bbbbbbbb-0000-0000-0000-000000000003';
grant select on qrend to public;
select pg_temp.ok('QR owner moves to their OTP login', (pg_temp.claim('00000000-0000-0000-0000-00000000aa08', pg_temp.l('QR Shop')) ->> 'moved_from_qr')::boolean);
select pg_temp.ok('…trial clock not reset for a shop already in use', (select current_period_end = (select e from qrend) from public.subscriptions where company_id='bbbbbbbb-0000-0000-0000-000000000003'));

-- paid shop: claim keeps the paid year
select pg_temp.ok('paid shop claimed: plan end unchanged (still ~1 year)', (pg_temp.claim('00000000-0000-0000-0000-00000000aa09', pg_temp.l('Paid Shop')) ->> 'ok')::boolean
  and (select status = 'active' and current_period_end > now() + interval '360 days' from public.subscriptions where company_id='bbbbbbbb-0000-0000-0000-000000000004'));

-- 10 wrong tries in an hour: stopped, and the stop holds even with the right licence
do $$ begin for i in 1..10 loop perform pg_temp.claim('00000000-0000-0000-0000-00000000aa03', 'ZZZZ-ZZZZ-ZZZZ-ZZZZ'); end loop; end $$;
reset role;
select pg_temp.ok('wrong tries are really saved (not undone)', (select count(*) from public.licence_claim_failures where user_id='00000000-0000-0000-0000-00000000aa03') >= 10);
select pg_temp.ok('MUST REFUSE: 11th try within the hour', (pg_temp.claim('00000000-0000-0000-0000-00000000aa03', pg_temp.l('Other Shop')) ->> 'error') like 'too_many_tries:%');

-- direct table access
select pg_temp.as_user('00000000-0000-0000-0000-00000000aa03'); set role authenticated;
select pg_temp.refused('MUST REFUSE: reading the failures table', $q$select * from public.licence_claim_failures$q$);
select pg_temp.refused('MUST REFUSE: linking a login to the owner row directly', $q$update public.staff set user_id = '00000000-0000-0000-0000-00000000aa03' where company_id = 'bbbbbbbb-0000-0000-0000-000000000005'$q$);
reset role;
select pg_temp.as_user('00000000-0000-0000-0000-00000000aa05', true); set role anon;
select pg_temp.refused('MUST REFUSE: anon role calls claim_licence', $q$select public.claim_licence('x')$q$);
reset role;
select (case when ok then 'PASS ' else 'FAIL ' end) || name || case when ok then '' else ' (' || info || ')' end from results order by n;
select count(*) filter (where ok) || ' passed, ' || count(*) filter (where not ok) || ' failed' from results;

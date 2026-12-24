-- Tests for 0014_kiro_creates_shops_qr_devices.sql. Fresh database after 00_stubs.sql and every migration (twice).
\set ON_ERROR_STOP on
set client_min_messages = warning;
create temp table results (n serial, name text, ok boolean, info text);
create temp table kept (k text primary key, v text);
grant all on results, kept to public; grant usage on sequence results_n_seq to public;
insert into public.country_defaults (country_code, currency_code, currency_minor_unit, currency_symbol, locale, default_timezone, date_format, tax_system, tax_label, prices_include_tax, receipt_title, default_taxes)
values ('IN','INR',2,'₹','en-IN','Asia/Kolkata','DD/MM/YYYY','gst','GST',false,'Tax invoice','[{"name":"CGST","bp":250},{"name":"SGST","bp":250}]')
on conflict do nothing;
insert into auth.users (id, email, email_confirmed_at) values
 ('00000000-0000-0000-0000-0000000000f1','founder@kiro.in', now()),
 ('00000000-0000-0000-0000-0000000000c1','cmo@kiro.in', now()),
 ('00000000-0000-0000-0000-0000000000a1','someone@gmail.com', now());
insert into auth.users (id) values ('00000000-0000-0000-0000-0000000000d1'),('00000000-0000-0000-0000-0000000000d2'),('00000000-0000-0000-0000-0000000000d3');  -- anonymous device logins
insert into public.platform_admins (user_id, role, name) values ('00000000-0000-0000-0000-0000000000f1','founder','Founder'),('00000000-0000-0000-0000-0000000000c1','cmo','CMO');
create or replace function pg_temp.as_user(u text, aal text default 'aal2') returns void language plpgsql as $$
begin perform set_config('request.jwt.claims', json_build_object('sub', u, 'aal', aal, 'role', 'authenticated')::text, false); end $$;
create or replace function pg_temp.ok(name text, cond boolean, info text default '') returns void language sql as $$ insert into results(name, ok, info) values (name, coalesce(cond,false), info) $$;
create or replace function pg_temp.no(name text, q text) returns void language plpgsql as $$
declare r jsonb; begin begin execute q into r; insert into results(name, ok, info) values (name, coalesce((r->>'ok')::boolean = false, false), coalesce(r->>'error','was allowed'));
exception when others then insert into results(name, ok, info) values (name, true, sqlerrm); end; end $$;
create or replace function pg_temp.refused(name text, q text) returns void language plpgsql as $$
begin begin execute q; insert into results(name, ok, info) values (name, false, 'was allowed');
exception when others then insert into results(name, ok, info) values (name, true, sqlerrm); end; end $$;

-- 1. public sign-up is closed
select pg_temp.as_user('00000000-0000-0000-0000-0000000000a1'); set role authenticated;
select pg_temp.refused('MUST REFUSE: public sign-up (create_company_v2)', $q$select public.create_company_v2('{"name":"My Cafe","country_code":"IN","outlet_type":"cafe"}')$q$);
select pg_temp.refused('MUST REFUSE: link a login by email (claim_staff closed)', $q$select public.claim_staff()$q$);
select pg_temp.refused('MUST REFUSE: a stranger creates a shop through the portal function', $q$select public.admin_create_shop('{"name":"X","country_code":"IN","outlet_type":"cafe","owner_name":"X","owner_mobile":"9876543210"}','test')$q$);
reset role;

-- 2. founder creates a shop
select pg_temp.as_user('00000000-0000-0000-0000-0000000000f1'); set role authenticated;
insert into kept select 'shop', public.admin_create_shop('{"name":"Chai Corner","country_code":"IN","outlet_type":"cafe","owner_name":"Ravi","owner_mobile":"9876543210"}', 'new customer from Pune')::text;
select pg_temp.ok('founder creates a shop: gets KR-IN-00001', ((select v from kept where k='shop')::jsonb ->> 'shop_no') = 'KR-IN-00001');
select pg_temp.ok('new shop starts on a 3-day trial', ((select v from kept where k='shop')::jsonb ->> 'status') = 'trial');
select pg_temp.refused('MUST REFUSE: create a shop with no reason', $q$select public.admin_create_shop('{"name":"Y","country_code":"IN","outlet_type":"cafe","owner_name":"Y","owner_mobile":"9876543211"}','')$q$);
select pg_temp.refused('MUST REFUSE: owner with a bad mobile', $q$select public.admin_create_shop('{"name":"Y","country_code":"IN","outlet_type":"cafe","owner_name":"Y","owner_mobile":"12345"}','test')$q$);
select pg_temp.refused('MUST REFUSE: owner with no mobile and no email', $q$select public.admin_create_shop('{"name":"Y","country_code":"IN","outlet_type":"cafe","owner_name":"Y"}','test')$q$);
-- QR for the owner
insert into kept select 'qr1', public.admin_device_invite(((select v from kept where k='shop')::jsonb ->> 'owner_staff_id')::uuid, 'owner first login') ->> 'qr';
select pg_temp.ok('the QR reads KIRO1:<shop number>:<secret>', (select v from kept where k='qr1') ~ '^KIRO1:KR-IN-00001:[A-Za-z0-9_-]{32}$');
reset role;
select pg_temp.ok('only a hash of the secret is stored, never the secret', not exists (select 1 from public.device_invites where encode(secret_hash,'escape') like '%' || split_part((select v from kept where k='qr1'), ':', 3) || '%'));
select pg_temp.ok('QR is valid for 15 minutes', (select bool_and(expires_at between now() + interval '14 minutes' and now() + interval '16 minutes') from public.device_invites));

-- 3. CMO cannot make shops or QRs
select pg_temp.as_user('00000000-0000-0000-0000-0000000000c1'); set role authenticated;
select pg_temp.refused('MUST REFUSE: CMO creates a shop', $q$select public.admin_create_shop('{"name":"Z","country_code":"IN","outlet_type":"cafe","owner_name":"Z","owner_mobile":"9876543212"}','test')$q$);
select pg_temp.refused('MUST REFUSE: CMO makes a device QR', format($q$select public.admin_device_invite(%L,'test')$q$, ((select v from kept where k='shop')::jsonb ->> 'owner_staff_id')));
reset role;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000f1','aal1'); set role authenticated;
select pg_temp.refused('MUST REFUSE: founder without the authenticator code', $q$select public.admin_create_shop('{"name":"Z","country_code":"IN","outlet_type":"cafe","owner_name":"Z","owner_mobile":"9876543212"}','test')$q$);
reset role;

-- 4. the owner's phone scans the QR
select pg_temp.as_user('00000000-0000-0000-0000-0000000000d1','aal1'); set role authenticated;
select pg_temp.no('MUST REFUSE: a made-up QR', $q$select public.claim_device_invite('KIRO1:KR-IN-00001:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA')$q$);
select pg_temp.no('MUST REFUSE: right secret, wrong shop number', format($q$select public.claim_device_invite(%L)$q$, replace((select v from kept where k='qr1'), 'KR-IN-00001', 'KR-IN-00002')));
select pg_temp.refused('MUST REFUSE: not a KIRO QR at all', $q$select public.claim_device_invite('https://evil.example/')$q$);
insert into kept select 'claim1', public.claim_device_invite((select v from kept where k='qr1'))::text;
select pg_temp.ok('owner''s phone joins the shop as owner', ((select v from kept where k='claim1')::jsonb ->> 'role') = 'owner');
select pg_temp.ok('the owner''s phone now sees its shop', (select count(*) from public.companies) = 1);
reset role;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000d2','aal1'); set role authenticated;
select pg_temp.no('MUST REFUSE: the same QR on a second phone', format($q$select public.claim_device_invite(%L)$q$, (select v from kept where k='qr1')));
select pg_temp.ok('a phone without a QR sees no shop', (select count(*) from public.companies) = 0);
reset role;

-- 5. only KIRO links devices: the owner cannot attach another login
select pg_temp.as_user('00000000-0000-0000-0000-0000000000d1','aal1'); set role authenticated;
select pg_temp.refused('MUST REFUSE: owner adds a person with a login attached', format($q$insert into public.staff (company_id, user_id, mobile, name, role) values (%L, '00000000-0000-0000-0000-0000000000d2', '9876500001', 'Friend', 'cashier')$q$, ((select v from kept where k='shop')::jsonb ->> 'company_id')));
insert into public.staff (company_id, mobile, name, role) values (((select v from kept where k='shop')::jsonb ->> 'company_id')::uuid, '9876500002', 'Sita', 'cashier');
select pg_temp.ok('owner can still add a PIN person (no login)', exists (select 1 from public.staff where name = 'Sita'));
select pg_temp.refused('MUST REFUSE: owner attaches a login to that person', $q$update public.staff set user_id = '00000000-0000-0000-0000-0000000000d2' where name = 'Sita'$q$);
reset role;

-- 6. KIRO adds a kitchen tablet; expiry; unlink
select pg_temp.as_user('00000000-0000-0000-0000-0000000000f1'); set role authenticated;
insert into kept select 'k1', public.admin_add_person(((select v from kept where k='shop')::jsonb ->> 'company_id')::uuid, 'Kitchen tablet', 'kitchen', '9876500003', null, 'kitchen screen')::text;
insert into kept select 'qr2', public.admin_device_invite((select v from kept where k='k1')::uuid, 'kitchen tablet') ->> 'qr';
insert into kept select 'qr3', public.admin_device_invite((select v from kept where k='k1')::uuid, 'made again') ->> 'qr';
select pg_temp.refused('MUST REFUSE: QR for a person whose device is already linked', format($q$select public.admin_device_invite(%L,'again')$q$, ((select v from kept where k='shop')::jsonb ->> 'owner_staff_id')));
select pg_temp.ok('people list shows the owner linked and the tablet waiting', (select count(*) filter (where device_linked) = 1 and count(*) filter (where invite_open_until is not null) = 1 from public.admin_shop_people(((select v from kept where k='shop')::jsonb ->> 'company_id')::uuid)));
reset role;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000d2','aal1'); set role authenticated;
select pg_temp.no('MUST REFUSE: the older QR after a new one was made', format($q$select public.claim_device_invite(%L)$q$, (select v from kept where k='qr2')));
reset role;
update public.device_invites set expires_at = now() - interval '1 minute' where used_at is null and cancelled_at is null;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000d2','aal1'); set role authenticated;
select pg_temp.no('MUST REFUSE: a QR after its 15 minutes', format($q$select public.claim_device_invite(%L)$q$, (select v from kept where k='qr3')));
reset role;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000f1'); set role authenticated;
insert into kept select 'qr4', public.admin_device_invite((select v from kept where k='k1')::uuid, 'new QR') ->> 'qr';
reset role;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000d2','aal1'); set role authenticated;
select pg_temp.ok('kitchen tablet joins with a fresh QR', (public.claim_device_invite((select v from kept where k='qr4')) ->> 'role') = 'kitchen');
reset role;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000f1'); set role authenticated;
select public.admin_unlink_device((select v from kept where k='k1')::uuid, 'tablet lost');
reset role;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000d2','aal1'); set role authenticated;
select pg_temp.ok('after unlinking, the tablet sees nothing', (select count(*) from public.companies) = 0);
reset role;

-- 7. guessing is stopped
delete from public.device_claim_failures;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000d3','aal1'); set role authenticated;
do $$ begin for i in 1..10 loop begin perform public.claim_device_invite('KIRO1:KR-IN-00001:' || lpad(i::text, 32, 'B')); exception when others then null; end; end loop; end $$;
reset role;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000f1'); set role authenticated;
insert into kept select 'qr5', public.admin_device_invite((select v from kept where k='k1')::uuid, 'after guesses') ->> 'qr';
reset role;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000d3','aal1'); set role authenticated;
select pg_temp.no('MUST REFUSE: after 10 wrong tries, even the right QR waits 15 minutes', format($q$select public.claim_device_invite(%L)$q$, (select v from kept where k='qr5')));
select pg_temp.refused('MUST REFUSE: a device reads the invites table', $q$select * from public.device_invites$q$);
reset role;
select pg_temp.ok('every KIRO action is in the portal log', (select count(*) from public.platform_admin_audit where action in ('shop created','device QR made','person added','device unlinked')) >= 6);
select (case when ok then 'PASS ' else 'FAIL ' end) || name || case when ok then '' else ' (' || info || ')' end from results order by n;
select count(*) filter (where ok) || ' passed, ' || count(*) filter (where not ok) || ' failed' from results;

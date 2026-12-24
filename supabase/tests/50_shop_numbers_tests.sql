-- Tests for 0013_shop_numbers.sql. Run on a fresh database after 00_stubs.sql and every migration (twice).
\set ON_ERROR_STOP on
set client_min_messages = warning;
create temp table results (n serial, name text, ok boolean, info text);
grant all on results to public; grant usage on sequence results_n_seq to public;
insert into auth.users (id, email, email_confirmed_at) values
 ('00000000-0000-0000-0000-0000000000a1','owner@shopa.in', now()),
 ('00000000-0000-0000-0000-0000000000f1','founder@kiro.in', now()),
 ('00000000-0000-0000-0000-0000000000c1','cmo@kiro.in', now());
insert into public.platform_admins (user_id, role, name) values ('00000000-0000-0000-0000-0000000000f1','founder','Founder'),('00000000-0000-0000-0000-0000000000c1','cmo','CMO');
create or replace function pg_temp.as_user(u text, aal text default 'aal2') returns void language plpgsql as $$
begin perform set_config('request.jwt.claims', json_build_object('sub', u, 'aal', aal, 'role', 'authenticated')::text, false); end $$;
create or replace function pg_temp.ok(name text, cond boolean, info text default '') returns void language sql as $$ insert into results(name, ok, info) values (name, coalesce(cond,false), info) $$;
create or replace function pg_temp.refused(name text, q text) returns void language plpgsql as $$
begin begin execute q; insert into results(name, ok, info) values (name, false, 'was allowed');
exception when others then insert into results(name, ok, info) values (name, true, sqlerrm); end; end $$;

-- new shops get numbers per country, in order
insert into public.companies (id, name, country_code) values ('aaaaaaaa-0000-0000-0000-000000000001','Shop A','IN');
insert into public.companies (id, name, country_code) values ('aaaaaaaa-0000-0000-0000-000000000002','Shop B','IN');
insert into public.companies (id, name, country_code) values ('aaaaaaaa-0000-0000-0000-000000000003','Dubai Cafe','AE');
insert into public.companies (id, name, country_code, shop_no) values ('aaaaaaaa-0000-0000-0000-000000000004','Sneaky','IN','KR-IN-99999');
select pg_temp.ok('first Indian shop is KR-IN-00001', (select shop_no from public.companies where id='aaaaaaaa-0000-0000-0000-000000000001') = 'KR-IN-00001');
select pg_temp.ok('second Indian shop is KR-IN-00002', (select shop_no from public.companies where id='aaaaaaaa-0000-0000-0000-000000000002') = 'KR-IN-00002');
select pg_temp.ok('first UAE shop is KR-AE-00001 (own count)', (select shop_no from public.companies where id='aaaaaaaa-0000-0000-0000-000000000003') = 'KR-AE-00001');
select pg_temp.ok('a number sent in at sign-up is ignored (gets KR-IN-00003)', (select shop_no from public.companies where id='aaaaaaaa-0000-0000-0000-000000000004') = 'KR-IN-00003');
select pg_temp.refused('MUST REFUSE: changing a shop number', $q$update public.companies set shop_no='KR-IN-00007' where id='aaaaaaaa-0000-0000-0000-000000000001'$q$);
select pg_temp.refused('MUST REFUSE: removing a shop number', $q$update public.companies set shop_no=null where id='aaaaaaaa-0000-0000-0000-000000000001'$q$);
update public.companies set name='Shop A Cafe' where id='aaaaaaaa-0000-0000-0000-000000000001';
select pg_temp.ok('renaming a shop keeps its number', (select shop_no from public.companies where id='aaaaaaaa-0000-0000-0000-000000000001') = 'KR-IN-00001');
delete from public.companies where id='aaaaaaaa-0000-0000-0000-000000000004';
insert into public.companies (id, name, country_code) values ('aaaaaaaa-0000-0000-0000-000000000005','Shop E','IN');
select pg_temp.ok('a closed shop''s number is never reused (next is KR-IN-00004)', (select shop_no from public.companies where id='aaaaaaaa-0000-0000-0000-000000000005') = 'KR-IN-00004');
insert into public.staff (id, company_id, user_id, email, name, role) values
 ('a0000000-0000-0000-0000-0000000000a1','aaaaaaaa-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000000a1','owner@shopa.in','Asha','owner');

-- founder portal
select pg_temp.as_user('00000000-0000-0000-0000-0000000000f1'); set role authenticated;
select pg_temp.ok('founder sees shop numbers in the shop list', (select count(*) from public.admin_list_shops() where shop_no like 'KR-%') = 4);
select pg_temp.ok('founder finds an owner by shop number', (select shop_no from public.admin_accounts('kr-in-00001') limit 1) = 'KR-IN-00001');
select pg_temp.refused('MUST REFUSE: anyone reads the counters table', $q$select * from public.shop_number_counters$q$);
reset role;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000c1'); set role authenticated;
select pg_temp.ok('CMO sees shop numbers but no emails', (select bool_and(shop_no is not null and owner_email is null) from public.admin_list_shops()));
select pg_temp.refused('MUST REFUSE: CMO searches accounts', $q$select * from public.admin_accounts('KR')$q$);
reset role;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000f1', 'aal1'); set role authenticated;
select pg_temp.refused('MUST REFUSE: founder without authenticator code', $q$select * from public.admin_list_shops()$q$);
reset role;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000a1'); set role authenticated;
select pg_temp.refused('MUST REFUSE: a shop owner opens the shop list', $q$select * from public.admin_list_shops()$q$);
select pg_temp.refused('MUST REFUSE: a shop owner makes a number', $q$select public.shop_no_next('IN')$q$);
reset role;
select (case when ok then 'PASS ' else 'FAIL ' end) || name || case when ok then '' else ' (' || info || ')' end from results order by n;
select count(*) filter (where ok) || ' passed, ' || count(*) filter (where not ok) || ' failed' from results;

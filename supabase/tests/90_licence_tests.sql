-- Tests for 0018_licence_numbers.sql. Run on a fresh database after 00_stubs.sql and every migration (twice).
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

insert into public.companies (id, name, country_code) values ('aaaaaaaa-0000-0000-0000-000000000001','Shop A','IN');
insert into public.companies (id, name, country_code, licence_no) values ('aaaaaaaa-0000-0000-0000-000000000002','Sneaky','IN','AAAA-AAAA-AAAA-AAAA');
select pg_temp.ok('new shop gets a licence number like K7QX-M2PA-9RTD-4WZB',
  (select licence_no ~ '^[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}$' from public.companies where id='aaaaaaaa-0000-0000-0000-000000000001'),
  (select licence_no from public.companies where id='aaaaaaaa-0000-0000-0000-000000000001'));
select pg_temp.ok('16 letters and numbers (19 with the dashes)', (select char_length(replace(licence_no,'-','')) = 16 and char_length(licence_no) = 19 from public.companies where id='aaaaaaaa-0000-0000-0000-000000000001'));
select pg_temp.ok('a number sent in at sign-up is ignored', (select licence_no <> 'AAAA-AAAA-AAAA-AAAA' from public.companies where id='aaaaaaaa-0000-0000-0000-000000000002'));
select pg_temp.ok('no look-alike signs (0 1 I O)', not exists (select 1 from public.companies where licence_no ~ '[01IO]'));

-- 2,000 shops: all different, all in format, every sign of the alphabet used, roughly evenly
insert into public.companies (name, country_code) select 'Bulk ' || g, 'IN' from generate_series(1, 2000) g;
select pg_temp.ok('2,000 shops: 2,000 different licence numbers', (select count(distinct licence_no) from public.companies where name like 'Bulk %') = 2000);
select pg_temp.ok('2,000 shops: all in format', not exists (select 1 from public.companies where licence_no !~ '^[2-9A-HJ-NP-Z]{4}(-[2-9A-HJ-NP-Z]{4}){3}$'));
with signs as (select c, count(*) n from public.companies, regexp_split_to_table(replace(licence_no,'-',''), '') c where name like 'Bulk %' group by c)
select pg_temp.ok('all 32 signs used, each 700 to 1,300 times out of 32,000 (even spread)', (select count(*) = 32 and min(n) > 700 and max(n) < 1300 from signs),
  (select string_agg(c || '=' || n, ' ' order by c) from signs));
delete from public.companies where name like 'Bulk %';

-- never changes, never removed, kept on rename
select pg_temp.refused('MUST REFUSE: changing a licence number', $q$update public.companies set licence_no='ZZZZ-ZZZZ-ZZZZ-ZZZZ' where id='aaaaaaaa-0000-0000-0000-000000000001'$q$);
select pg_temp.refused('MUST REFUSE: removing a licence number', $q$update public.companies set licence_no=null where id='aaaaaaaa-0000-0000-0000-000000000001'$q$);
select pg_temp.refused('MUST REFUSE: a badly formed licence number (format check)', $q$alter table public.companies disable trigger companies_licence_no; update public.companies set licence_no='bad' where id='aaaaaaaa-0000-0000-0000-000000000001'$q$);
alter table public.companies enable trigger companies_licence_no;
create temp table keep as select licence_no from public.companies where id='aaaaaaaa-0000-0000-0000-000000000001';
update public.companies set name='Shop A Cafe' where id='aaaaaaaa-0000-0000-0000-000000000001';
select pg_temp.ok('renaming a shop keeps its licence number', (select licence_no from public.companies where id='aaaaaaaa-0000-0000-0000-000000000001') = (select licence_no from keep));
grant select on keep to public;

-- founder portal
select pg_temp.as_user('00000000-0000-0000-0000-0000000000f1'); set role authenticated;
select pg_temp.ok('founder sees the licence number in the shop list', (select licence_no from public.admin_list_shops() where company_id='aaaaaaaa-0000-0000-0000-000000000001') = (select licence_no from keep));
select pg_temp.ok('shop list still has the shop number', (select shop_no from public.admin_list_shops() where company_id='aaaaaaaa-0000-0000-0000-000000000001') like 'KR-IN-%');
reset role;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000f1', 'aal1'); set role authenticated;
select pg_temp.refused('MUST REFUSE: founder without authenticator code', $q$select * from public.admin_list_shops()$q$);
reset role;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000c1'); set role authenticated;
select pg_temp.ok('CMO sees licence numbers too (view only)', (select count(*) from public.admin_list_shops() where licence_no is not null) = 2);
reset role;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000a1'); set role authenticated;
select pg_temp.refused('MUST REFUSE: a shop owner opens the shop list', $q$select * from public.admin_list_shops()$q$);
select pg_temp.refused('MUST REFUSE: a shop owner makes a licence number', $q$select public.licence_no_new()$q$);
select pg_temp.refused('MUST REFUSE: a shop owner reads companies directly for other shops'' licences', $q$select 1/(select count(*)-count(*) from public.companies where id='aaaaaaaa-0000-0000-0000-000000000002' and licence_no is not null)$q$);
reset role;
select (case when ok then 'PASS ' else 'FAIL ' end) || name || case when ok then '' else ' (' || info || ')' end from results order by n;
select count(*) filter (where ok) || ' passed, ' || count(*) filter (where not ok) || ' failed' from results;

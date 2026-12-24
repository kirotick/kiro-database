-- Tests for 0012_team_member_role.sql. Run after 00_stubs.sql and every migration (twice).
\set ON_ERROR_STOP on
set client_min_messages = warning;
create temp table results (n serial, name text, ok boolean, info text);
grant all on results to public; grant usage on sequence results_n_seq to public;
insert into auth.users (id, email, email_confirmed_at) values
 ('00000000-0000-0000-0000-0000000000a1','owner@shopa.in', now()),
 ('00000000-0000-0000-0000-0000000000f1','founder@kiro.in', now()),
 ('00000000-0000-0000-0000-0000000000e1','ceo@kiro.in', now()),
 ('00000000-0000-0000-0000-0000000000d1','ops@kiro.in', now()),
 ('00000000-0000-0000-0000-0000000000d2','support@kiro.in', now());
insert into public.companies (id, name, country_code) values ('aaaaaaaa-0000-0000-0000-000000000001','Shop A','IN');
insert into public.subscriptions (company_id, plan_code, status, current_period_end) values ('aaaaaaaa-0000-0000-0000-000000000001','pro','active', now() + interval '300 days');
insert into public.staff (id, company_id, user_id, email, name, role) values
 ('a0000000-0000-0000-0000-0000000000a1','aaaaaaaa-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000000a1','owner@shopa.in','Asha','owner');
insert into public.platform_admins (user_id, role, name) values ('00000000-0000-0000-0000-0000000000f1','founder','Founder'),('00000000-0000-0000-0000-0000000000e1','ceo','CEO');
create or replace function pg_temp.as_user(u text, aal text default 'aal2') returns void language plpgsql as $$
begin perform set_config('request.jwt.claims', json_build_object('sub', u, 'aal', aal, 'role', 'authenticated')::text, false); end $$;
create or replace function pg_temp.ok(name text, cond boolean, info text default '') returns void language sql as $$ insert into results(name, ok, info) values (name, coalesce(cond,false), info) $$;
create or replace function pg_temp.refused(name text, q text) returns void language plpgsql as $$
begin begin execute q; insert into results(name, ok, info) values (name, false, 'was allowed');
exception when others then insert into results(name, ok, info) values (name, true, sqlerrm); end; end $$;

-- founder adds a team member
select pg_temp.as_user('00000000-0000-0000-0000-0000000000f1'); set role authenticated;
select public.admin_set_team('OPS@kiro.in', 'team', 'Ravi (operations)');
select pg_temp.ok('founder adds "Other team member" (role team)', exists (select 1 from public.admin_team() where email = 'ops@kiro.in' and role = 'team'));
select pg_temp.refused('MUST REFUSE: unknown role', $q$select public.admin_set_team('support@kiro.in','boss','X')$q$);
select pg_temp.refused('MUST REFUSE: an email that runs a shop', $q$select public.admin_set_team('owner@shopa.in','team','Asha')$q$);
select pg_temp.refused('MUST REFUSE: an email with no KIRO login', $q$select public.admin_set_team('nobody@kiro.in','team','Nobody')$q$);
select pg_temp.ok('founder admin_me says founder', (public.admin_me() ->> 'role') = 'founder');
reset role;

-- the team member
select pg_temp.as_user('00000000-0000-0000-0000-0000000000d1'); set role authenticated;
select pg_temp.ok('team member admin_me says team, with name', (public.admin_me() ->> 'role') = 'team' and (public.admin_me() ->> 'name') = 'Ravi (operations)');
select pg_temp.ok('team member sees the shops list', (select count(*) from public.admin_list_shops()) = 1);
select pg_temp.ok('team member does NOT see owners'' emails', (select owner_email is null from public.admin_list_shops() limit 1));
select pg_temp.ok('team member sees overview with no money', public.admin_overview() is not null and not (public.admin_overview() ? 'plan_revenue') and not (public.admin_overview() ? 'online_payments_30d'));
select pg_temp.refused('MUST REFUSE: team member changes a plan', $q$select public.admin_set_plan_logged('aaaaaaaa-0000-0000-0000-000000000001','basic','active', now()+interval '1 day', 1, 'test')$q$);
select pg_temp.refused('MUST REFUSE: team member old plan function', $q$select public.admin_set_plan('aaaaaaaa-0000-0000-0000-000000000001','basic','active', now()+interval '1 day', 1, 'test')$q$);
select pg_temp.refused('MUST REFUSE: team member sees payments', $q$select * from public.admin_plan_payments(10,0)$q$);
select pg_temp.refused('MUST REFUSE: team member sees accounts', $q$select * from public.admin_accounts('')$q$);
select pg_temp.refused('MUST REFUSE: team member sees the team', $q$select * from public.admin_team()$q$);
select pg_temp.refused('MUST REFUSE: team member adds someone', $q$select public.admin_set_team('support@kiro.in','founder','Me too')$q$);
select pg_temp.refused('MUST REFUSE: team member reads subscriptions table directly', $q$do $d$ begin if (select count(*) from public.subscriptions) > 0 then null; else raise exception 'not visible'; end if; end $d$$q$);
reset role;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000d1', 'aal1'); set role authenticated;
select pg_temp.refused('MUST REFUSE: team member without the authenticator code', $q$select public.admin_me()$q$);
reset role;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000e1'); set role authenticated;
select pg_temp.ok('CEO still sees owners'' emails', (select owner_email = 'owner@shopa.in' from public.admin_list_shops() limit 1));
select pg_temp.refused('MUST REFUSE: CEO adds a team member (founder only)', $q$select public.admin_set_team('support@kiro.in','team','S')$q$);
reset role;
select pg_temp.as_user('00000000-0000-0000-0000-0000000000a1'); set role authenticated;
select pg_temp.refused('MUST REFUSE: a shop owner opens the team area', $q$select public.admin_me()$q$);
reset role;
-- founder changes and removes
select pg_temp.as_user('00000000-0000-0000-0000-0000000000f1'); set role authenticated;
select public.admin_set_team('ops@kiro.in', 'ceo', 'Ravi');
select pg_temp.ok('founder changes team → CEO', exists (select 1 from public.admin_team() where email = 'ops@kiro.in' and role = 'ceo'));
select public.admin_remove_team('00000000-0000-0000-0000-0000000000d1');
select pg_temp.ok('founder removes them', not exists (select 1 from public.admin_team() where email = 'ops@kiro.in'));
select pg_temp.refused('MUST REFUSE: founder removes themself', $q$select public.admin_remove_team('00000000-0000-0000-0000-0000000000f1')$q$);
select pg_temp.refused('MUST REFUSE: last founder made CEO', $q$select public.admin_set_team('founder@kiro.in','ceo','F')$q$);
reset role;
select pg_temp.ok('team changes are in the portal log', (select count(*) from public.platform_admin_audit where action in ('team added','team role changed','team removed')) >= 3);
select (case when ok then 'PASS ' else 'FAIL ' end) || name || case when ok then '' else ' (' || info || ')' end from results order by n;
select count(*) filter (where ok) || ' passed, ' || count(*) filter (where not ok) || ' failed' from results;

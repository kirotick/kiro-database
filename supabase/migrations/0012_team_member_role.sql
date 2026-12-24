-- 0012_team_member_role.sql  (KIRO, 21 Dec 2026)
-- Owner request 21 Dec 2026: company logins for the founders, the CEO and the other KIRO staff, inside the app.
-- 0011 has three roles (founder, ceo, cmo). This adds a fourth, "team" (any other KIRO staff member), with the
-- same rights as the CMO: shops and growth numbers only. No money, no owners' emails, no account actions, no plan changes.
-- Only a founder adds, changes or removes team logins (admin_set_team, admin_remove_team; unchanged rules:
-- the email must already have a KIRO login, must not run a shop, KIRO always keeps one founder, nobody removes themselves).
-- Needs 0011 first. Safe to run twice.

alter table public.platform_admins drop constraint if exists platform_admins_role_ok;
alter table public.platform_admins add constraint platform_admins_role_ok check (role in ('founder','ceo','cmo','team'));

-- A "team" member passes every check the CMO passes, and is treated exactly like the CMO inside the functions
-- (for example admin_list_shops hides owners' emails when the role is 'cmo'), so this function returns 'cmo' for them.
create or replace function public.portal_need(p_roles text[]) returns text
language plpgsql stable security definer set search_path = public, pg_temp as $$
declare r text := public.platform_role();
begin
  if r is null then raise exception 'not_allowed: KIRO portal with two-step sign-in only' using errcode = '42501'; end if;
  if r = 'team' then
    if 'cmo' = any (p_roles) then return 'cmo'; end if;
    raise exception 'not_allowed: your portal role (team) cannot do this' using errcode = '42501';
  end if;
  if not (r = any (p_roles)) then raise exception 'not_allowed: your portal role (%) cannot do this', r using errcode = '42501'; end if;
  return r;
end $$;
revoke all on function public.portal_need(text[]) from public, anon, authenticated;

-- Who am I: the real role (founder, ceo, cmo or team), so the app shows the right screens.
create or replace function public.admin_me() returns jsonb
language plpgsql stable security definer set search_path = public, pg_temp as $$
begin
  perform public.portal_need(array['founder','ceo','cmo']);
  return jsonb_build_object('role', public.platform_role(), 'name', (select name from public.platform_admins where user_id = auth.uid()),
    'email', (select email::text from auth.users where id = auth.uid()));
end $$;
revoke all on function public.admin_me() from public, anon;
grant execute on function public.admin_me() to authenticated;

-- Founder adds or changes a team login: now also the "team" role.
create or replace function public.admin_set_team(p_email text, p_role text, p_name text) returns void
language plpgsql security definer set search_path = public, pg_temp as $$
declare uid uuid; old text;
begin
  perform public.portal_need(array['founder']);
  if p_role is null or p_role not in ('founder','ceo','cmo','team') then raise exception 'invalid_input: role must be founder, ceo, cmo or team' using errcode = '22023'; end if;
  if char_length(btrim(coalesce(p_name, ''))) not between 1 and 60 then raise exception 'invalid_input: name 1 to 60 characters' using errcode = '22023'; end if;
  select id into uid from auth.users where lower(email) = lower(btrim(coalesce(p_email, '')));
  if uid is null then raise exception 'not_found: ask them to create a KIRO login with this email first' using errcode = 'P0002'; end if;
  if exists (select 1 from public.staff where user_id = uid and active) then raise exception 'not_allowed: this email runs a shop; use a separate email for the KIRO team' using errcode = '42501'; end if;
  select role into old from public.platform_admins where user_id = uid;
  if old = 'founder' and p_role <> 'founder' and (select count(*) from public.platform_admins where role = 'founder') = 1 then
    raise exception 'not_allowed: KIRO must keep at least one founder' using errcode = '42501';
  end if;
  insert into public.platform_admins (user_id, role, name, added_by) values (uid, p_role, btrim(p_name), auth.uid())
  on conflict (user_id) do update set role = excluded.role, name = excluded.name;
  perform public.portal_log(case when old is null then 'team added' else 'team role changed' end, lower(btrim(p_email)), coalesce(old || ' → ', '') || p_role);
end $$;
revoke all on function public.admin_set_team(text, text, text) from public, anon;
grant execute on function public.admin_set_team(text, text, text) to authenticated;

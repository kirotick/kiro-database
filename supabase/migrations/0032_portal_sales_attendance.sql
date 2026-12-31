-- 0032_portal_sales_attendance.sql  (KIRO, 31 Dec 2026). Safe to run twice.
-- Owner decisions, 31 Dec 2026, for the founder portal:
--   1. A "Sales" team role: demos and the overview only (like Team): no prices, discounts, deletes or team changes.
--   2. The founder can delete test and demo shops with all their data. A typed shop number and a reason are required;
--      a shop that has paid needs a second confirmation (p_paid_ok). Every delete is written to the portal log.
--   3. KIRO team attendance: each person taps Check in / Check out in the portal; the founder and CEO see everyone's
--      days, hours, late and absent, and can correct a day with a reason (logged).
-- Needs 0011, 0012, 0023 (portal roles), 0016 (shop delete pattern), 0026 (kiro_payments).

alter table public.platform_admins drop constraint if exists platform_admins_role_ok;
alter table public.platform_admins add constraint platform_admins_role_ok check (role in ('founder', 'ceo', 'cmo', 'team', 'sales'));

create or replace function public.portal_need(p_roles text[]) returns text
language plpgsql stable security definer set search_path = public, pg_temp as $$
declare r text := public.platform_role();
begin
  if r is null then raise exception 'not_allowed: KIRO portal with two-step sign-in only' using errcode = '42501'; end if;
  if r in ('team', 'sales') then
    -- Team and Sales: demos and the overview (what CMO-level actions allow), plus anything that names them.
    if r = any (p_roles) then return r; end if;
    if 'cmo' = any (p_roles) then return 'cmo'; end if;
    raise exception 'not_allowed: your portal role (%) cannot do this', r using errcode = '42501';
  end if;
  if not (r = any (p_roles)) then raise exception 'not_allowed: your portal role (%) cannot do this', r using errcode = '42501'; end if;
  return r;
end $$;

create or replace function public.admin_set_team(p_email text, p_role text, p_name text) returns void
language plpgsql security definer set search_path = public, pg_temp as $$
declare uid uuid; old text;
begin
  perform public.portal_need(array['founder']);
  if p_role is null or p_role not in ('founder','ceo','cmo','team','sales') then raise exception 'invalid_input: role must be founder, ceo, cmo, team or sales' using errcode = '22023'; end if;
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

create or replace function public.admin_add_team_login(p_user uuid, p_username text, p_role text, p_name text) returns jsonb
language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare v_user text := lower(btrim(coalesce(p_username, ''))); v_email text;
begin
  perform public.portal_need(array['founder']);
  if v_user !~ '^[a-z0-9][a-z0-9._-]{2,29}$' then raise exception 'invalid_input: username is 3 to 30 small letters, numbers, dot, dash or underscore' using errcode = '22023'; end if;
  if p_role not in ('founder','ceo','cmo','team','sales') then raise exception 'invalid_input: role must be founder, ceo, cmo, team or sales' using errcode = '22023'; end if;
  if char_length(btrim(coalesce(p_name, ''))) not between 1 and 60 then raise exception 'invalid_input: name 1 to 60 characters' using errcode = '22023'; end if;
  select email into v_email from auth.users where id = p_user;
  if v_email is distinct from v_user || '@team.kirobill.com' then raise exception 'invalid_input: this login was not made for that username' using errcode = '22023'; end if;
  if exists (select 1 from public.platform_admins where username = v_user and user_id <> p_user) then raise exception 'invalid_input: that username is taken' using errcode = '22023'; end if;
  insert into public.platform_admins (user_id, role, name, added_by, username, must_change_password)
  values (p_user, p_role, btrim(p_name), auth.uid(), v_user, true)
  on conflict (user_id) do update set role = excluded.role, name = excluded.name, username = excluded.username, must_change_password = true;
  perform public.portal_log('team login made', v_user, btrim(p_name) || ' (' || p_role || '). Must set their own password at first sign-in.');
  return jsonb_build_object('ok', true, 'username', v_user);
end $$;


-- ---------------------------------------------------------------- 2. delete a test or demo shop
create or replace function public.admin_delete_shop(p_company uuid, p_shop_no_typed text, p_reason text, p_paid_ok boolean default false)
returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v_name text; v_shop text; v_demo boolean; v_paid boolean; v_users uuid[]; n int := 0;
begin
  perform public.portal_need(array['founder']);
  if char_length(btrim(coalesce(p_reason, ''))) < 3 then raise exception 'invalid_input: give a reason' using errcode = '22023'; end if;
  select c.name, c.shop_no, c.is_demo into v_name, v_shop, v_demo from public.companies c where c.id = p_company for update;
  if v_name is null then raise exception 'not_found: no such shop' using errcode = 'P0002'; end if;
  if upper(btrim(coalesce(p_shop_no_typed, ''))) <> upper(coalesce(v_shop, '')) then
    raise exception 'invalid_input: type the shop number exactly (%) to confirm', v_shop using errcode = '22023';
  end if;
  v_paid := exists (select 1 from public.kiro_payments p where p.company_id = p_company and p.status = 'paid')
         or exists (select 1 from public.subscriptions s where s.company_id = p_company and s.status = 'active');
  if v_paid and not coalesce(p_paid_ok, false) then
    return jsonb_build_object('ok', false, 'reason', 'paid', 'message', 'This shop has paid. Confirm a second time to delete it.');
  end if;
  -- Logins that belong only to this shop go with it (never a KIRO team login, never one used by another shop).
  select coalesce(array_agg(st.user_id), '{}') into v_users from public.staff st
   where st.company_id = p_company and st.user_id is not null
     and not exists (select 1 from public.platform_admins pa where pa.user_id = st.user_id)
     and not exists (select 1 from public.staff o where o.user_id = st.user_id and o.company_id <> p_company);
  delete from public.companies where id = p_company;
  delete from auth.sessions where user_id = any (v_users);
  delete from auth.users where id = any (v_users);
  get diagnostics n = row_count;
  perform public.portal_log('shop deleted', v_shop || ' ' || v_name,
    btrim(p_reason) || case when v_demo then ' (demo shop)' else '' end || case when v_paid then ' (had paid)' else '' end || ', ' || n || ' logins removed');
  return jsonb_build_object('ok', true, 'shop_no', v_shop, 'logins_removed', n);
end $$;
revoke all on function public.admin_delete_shop(uuid, text, text, boolean) from public, anon;
grant execute on function public.admin_delete_shop(uuid, text, text, boolean) to authenticated;

-- ---------------------------------------------------------------- 3. KIRO team attendance
create table if not exists public.kiro_team_attendance (
  user_id       uuid not null references auth.users(id) on delete cascade,
  day           date not null,
  in_at         timestamptz,
  out_at        timestamptz,
  status        text not null default 'present' check (status in ('present', 'absent', 'leave', 'holiday')),
  note          text check (char_length(coalesce(note, '')) <= 200),
  corrected_by  uuid,
  correction    text check (char_length(coalesce(correction, '')) <= 200),
  updated_at    timestamptz not null default now(),
  primary key (user_id, day),
  check (out_at is null or in_at is null or out_at >= in_at)
);
alter table public.kiro_team_attendance enable row level security;   -- functions only
revoke all on public.kiro_team_attendance from public, anon, authenticated;

create table if not exists public.kiro_team_settings (id int primary key default 1 check (id = 1), start_time time not null default '10:00', tz text not null default 'Asia/Kolkata');
alter table public.kiro_team_settings enable row level security;
revoke all on public.kiro_team_settings from public, anon, authenticated;
insert into public.kiro_team_settings (id) values (1) on conflict (id) do nothing;

create or replace function public.kiro_team_today() returns date
language sql stable set search_path = public, pg_temp as $$
  select (now() at time zone (select tz from public.kiro_team_settings where id = 1))::date
$$;

create or replace function public.team_attendance_row(a public.kiro_team_attendance) returns jsonb
language sql stable set search_path = public, pg_temp as $$
  select jsonb_build_object('day', a.day, 'in_at', a.in_at, 'out_at', a.out_at, 'status', a.status, 'note', a.note,
    'minutes', case when a.in_at is not null then floor(extract(epoch from (coalesce(a.out_at, case when a.day = public.kiro_team_today() then now() end) - a.in_at)) / 60)::int end,
    'late', a.in_at is not null and (a.in_at at time zone s.tz)::time > s.start_time + interval '10 minutes',
    'corrected', a.corrected_by is not null, 'correction', a.correction)
  from public.kiro_team_settings s where s.id = 1
$$;

-- Anyone with a portal role checks themselves in and out.
create or replace function public.team_check_in(p_note text default null) returns jsonb
language plpgsql security definer set search_path = public, pg_temp as $$
declare a public.kiro_team_attendance; d date := public.kiro_team_today();
begin
  if public.platform_role() is null then raise exception 'not_allowed: KIRO team only' using errcode = '42501'; end if;
  insert into public.kiro_team_attendance (user_id, day, in_at, note) values (auth.uid(), d, now(), nullif(left(btrim(coalesce(p_note, '')), 200), ''))
  on conflict (user_id, day) do update set out_at = null, status = 'present', in_at = coalesce(public.kiro_team_attendance.in_at, now()), updated_at = now()
  returning * into a;
  return public.team_attendance_row(a);
end $$;

create or replace function public.team_check_out() returns jsonb
language plpgsql security definer set search_path = public, pg_temp as $$
declare a public.kiro_team_attendance;
begin
  if public.platform_role() is null then raise exception 'not_allowed: KIRO team only' using errcode = '42501'; end if;
  update public.kiro_team_attendance set out_at = now(), updated_at = now()
   where user_id = auth.uid() and day = public.kiro_team_today() and in_at is not null returning * into a;
  if a.user_id is null then raise exception 'not_checked_in: check in first' using errcode = '22023'; end if;
  return public.team_attendance_row(a);
end $$;

create or replace function public.team_my_attendance(p_days int default 31) returns jsonb
language plpgsql stable security definer set search_path = public, pg_temp as $$
begin
  if public.platform_role() is null then raise exception 'not_allowed: KIRO team only' using errcode = '42501'; end if;
  return jsonb_build_object('today', public.kiro_team_today(), 'start_time', (select to_char(start_time, 'HH24:MI') from public.kiro_team_settings where id = 1),
    'days', coalesce((select jsonb_agg(public.team_attendance_row(a) order by a.day desc) from public.kiro_team_attendance a
      where a.user_id = auth.uid() and a.day > public.kiro_team_today() - least(greatest(coalesce(p_days, 31), 1), 366)), '[]'::jsonb));
end $$;

-- Founder and CEO: everyone, for a date range (at most 92 days). People with no row on a past work day are absent.
create or replace function public.admin_team_attendance(p_from date, p_to date) returns jsonb
language plpgsql stable security definer set search_path = public, pg_temp as $$
begin
  perform public.portal_need(array['founder', 'ceo']);
  if p_from is null or p_to is null or p_to < p_from or p_to - p_from > 92 then raise exception 'invalid_input: choose up to 92 days' using errcode = '22023'; end if;
  return jsonb_build_object('today', public.kiro_team_today(), 'start_time', (select to_char(start_time, 'HH24:MI') from public.kiro_team_settings where id = 1),
    'people', coalesce((select jsonb_agg(jsonb_build_object('user_id', pa.user_id, 'name', coalesce(nullif(pa.name, ''), u.email), 'role', pa.role,
       'days', coalesce((select jsonb_agg(public.team_attendance_row(a) order by a.day) from public.kiro_team_attendance a
                          where a.user_id = pa.user_id and a.day between p_from and p_to), '[]'::jsonb)) order by pa.role, pa.name)
       from public.platform_admins pa join auth.users u on u.id = pa.user_id), '[]'::jsonb));
end $$;

create or replace function public.admin_team_attendance_fix(p_user uuid, p_day date, p_status text, p_in timestamptz, p_out timestamptz, p_reason text) returns jsonb
language plpgsql security definer set search_path = public, pg_temp as $$
declare a public.kiro_team_attendance; v_name text;
begin
  perform public.portal_need(array['founder', 'ceo']);
  select coalesce(nullif(name, ''), p_user::text) into v_name from public.platform_admins where user_id = p_user;
  if v_name is null then raise exception 'not_found: not a KIRO team member' using errcode = 'P0002'; end if;
  if p_status not in ('present', 'absent', 'leave', 'holiday') then raise exception 'invalid_input: status' using errcode = '22023'; end if;
  if p_day is null or p_day > public.kiro_team_today() then raise exception 'invalid_input: a day up to today' using errcode = '22023'; end if;
  if char_length(btrim(coalesce(p_reason, ''))) < 3 then raise exception 'invalid_input: give a reason' using errcode = '22023'; end if;
  if p_status = 'present' and p_in is null then raise exception 'invalid_input: present needs an in time' using errcode = '22023'; end if;
  if p_out is not null and p_in is not null and p_out < p_in then raise exception 'invalid_input: out is before in' using errcode = '22023'; end if;
  insert into public.kiro_team_attendance (user_id, day, in_at, out_at, status, corrected_by, correction, updated_at)
  values (p_user, p_day, case when p_status = 'present' then p_in end, case when p_status = 'present' then p_out end, p_status, auth.uid(), left(btrim(p_reason), 200), now())
  on conflict (user_id, day) do update set in_at = excluded.in_at, out_at = excluded.out_at, status = excluded.status,
    corrected_by = excluded.corrected_by, correction = excluded.correction, updated_at = now()
  returning * into a;
  perform public.portal_log('team attendance corrected', v_name || ' ' || p_day, p_status || ': ' || btrim(p_reason));
  return public.team_attendance_row(a);
end $$;

create or replace function public.admin_team_set_start(p_time time) returns jsonb
language plpgsql security definer set search_path = public, pg_temp as $$
begin
  perform public.portal_need(array['founder']);
  if p_time is null then raise exception 'invalid_input: time' using errcode = '22023'; end if;
  update public.kiro_team_settings set start_time = p_time where id = 1;
  perform public.portal_log('team start time', to_char(p_time, 'HH24:MI'), 'Late is 10 minutes after this');
  return jsonb_build_object('ok', true, 'start_time', to_char(p_time, 'HH24:MI'));
end $$;

revoke all on function public.kiro_team_today() from public, anon;
revoke all on function public.team_attendance_row(public.kiro_team_attendance) from public, anon, authenticated;
revoke all on function public.team_check_in(text) from public, anon;
revoke all on function public.team_check_out() from public, anon;
revoke all on function public.team_my_attendance(int) from public, anon;
revoke all on function public.admin_team_attendance(date, date) from public, anon;
revoke all on function public.admin_team_attendance_fix(uuid, date, text, timestamptz, timestamptz, text) from public, anon;
revoke all on function public.admin_team_set_start(time) from public, anon;
grant execute on function public.team_check_in(text), public.team_check_out(), public.team_my_attendance(int),
  public.admin_team_attendance(date, date), public.admin_team_attendance_fix(uuid, date, text, timestamptz, timestamptz, text),
  public.admin_team_set_start(time), public.kiro_team_today() to authenticated;

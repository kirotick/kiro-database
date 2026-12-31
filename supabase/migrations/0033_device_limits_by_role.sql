-- 0033_device_limits_by_role.sql  (KIRO, 31 Dec 2026). Safe to run twice.
-- Owner decision, 31 Dec 2026:
--   * Owner, manager and cashier: logged in on at most 3 devices at the same time.
--   * A 4th device is REFUSED (not "pick one to log out"): the person logs out on one of the 3 first.
--   * Kitchen, waiter and every other role: no limit (one kitchen login can run every kitchen screen).
-- Rules kept from 0029/0031: the same device logging in again replaces its own old log-in (never counted twice),
-- "Log out of this device" frees a place at once, a signed-out log-in is refused everywhere, QR-joined devices are
-- not counted.
-- Lost or broken device: a log-in not used for 30 days no longer counts; it is ended (reason 'idle') when the
-- next device logs in, so a lost phone can never keep the login locked out.
-- A refused 4th log-in is also removed from Supabase Auth, so that device cannot use the server at all.
-- The limits live in a table (kiro_device_limits) so they can be changed later without new code.
-- Needs 0029 and 0031.

create table if not exists public.kiro_device_limits (
  role text primary key check (role ~ '^[a-z_]{2,20}$'),
  max_devices int not null check (max_devices between 1 and 50)
);
alter table public.kiro_device_limits enable row level security;   -- no policies: only these functions read it
revoke all on public.kiro_device_limits from anon, authenticated;
insert into public.kiro_device_limits (role, max_devices) values ('owner', 3), ('manager', 3), ('cashier', 3)
  on conflict (role) do nothing;

-- New sign-out reason 'idle' (a log-in not used for 30 days, ended to free its place).
alter table public.kiro_sessions drop constraint if exists kiro_sessions_ended_reason_check;
alter table public.kiro_sessions add constraint kiro_sessions_ended_reason_check
  check (ended_reason is null or ended_reason in ('signed_out', 'signed_in_elsewhere', 'removed_by_owner', 'signed_in_again', 'month', 'idle'));

create or replace function public.session_claim(p_company uuid, p_device_id text, p_device_name text, p_replace uuid default null) returns jsonb
language plpgsql security definer set search_path = public, pg_temp as $$
declare
  sid uuid := public.kiro_jwt_session(); uid uuid := auth.uid(); v_role text; s public.kiro_sessions;
  v_name text := nullif(left(regexp_replace(btrim(coalesce(p_device_name, '')), '[\u0000-\u001f<>]', '', 'g'), 60), '');
  v_others uuid[]; v_ended uuid[] := '{}'; v_max int; v_idle uuid[]; v_in_use int; v_list jsonb;
begin
  if uid is null then raise exception 'not_allowed' using errcode = '42501'; end if;
  if p_device_id is null or p_device_id !~ '^[A-Za-z0-9_-]{8,64}$' then raise exception 'invalid_input: device id' using errcode = '22023'; end if;
  select role into v_role from public.staff where user_id = uid and company_id = p_company and active limit 1;
  if v_role is null then raise exception 'not_allowed' using errcode = '42501'; end if;
  if coalesce((auth.jwt() ->> 'is_anonymous')::boolean, false) then
    return jsonb_build_object('ok', true, 'role', v_role, 'limited', false);
  end if;
  if sid is null then raise exception 'no_session: sign in again' using errcode = '42501'; end if;
  perform pg_advisory_xact_lock(hashtextextended('kiro-session:' || uid::text, 0));

  select * into s from public.kiro_sessions where session_id = sid;
  if s.session_id is not null and s.ended_at is not null then
    return jsonb_build_object('ok', false, 'reason', s.ended_reason);
  end if;

  -- The same device logging in again replaces its old log-in (never counted twice).
  select coalesce(array_agg(session_id), '{}') into v_others from public.kiro_sessions
   where user_id = uid and ended_at is null and session_id <> sid and device_id = p_device_id;
  if cardinality(v_others) > 0 then perform public.kiro_end_sessions(v_others, 'signed_in_again', uid); v_ended := v_ended || v_others; end if;
  -- A device picked by hand (older apps) is logged out.
  if p_replace is not null and exists (select 1 from public.kiro_sessions where session_id = p_replace and user_id = uid and ended_at is null and session_id <> sid) then
    perform public.kiro_end_sessions(array[p_replace], 'removed_by_owner', uid); v_ended := v_ended || p_replace;
  end if;

  -- The limit for this role (0033). Only a NEW log-in is checked; a device already in counts as one of the places.
  select max_devices into v_max from public.kiro_device_limits where role = v_role;
  if v_max is not null and s.session_id is null then
    select coalesce(array_agg(session_id), '{}') into v_idle from public.kiro_sessions
     where user_id = uid and ended_at is null and session_id <> sid and last_seen_at < now() - interval '30 days';
    if cardinality(v_idle) > 0 then perform public.kiro_end_sessions(v_idle, 'idle', uid); v_ended := v_ended || v_idle; end if;
    select count(*) into v_in_use from public.kiro_sessions where user_id = uid and ended_at is null and session_id <> sid;
    if v_in_use >= v_max then
      select coalesce(jsonb_agg(jsonb_build_object('device_name', coalesce(device_name, 'A device'), 'last_seen_at', last_seen_at) order by last_seen_at desc), '[]')
        into v_list from public.kiro_sessions where user_id = uid and ended_at is null and session_id <> sid;
      begin delete from auth.sessions where id = sid;  -- the refused log-in cannot be used for anything
      exception when others then null; end;
      insert into public.audit_log (company_id, actor_user_id, action, detail)
      values (p_company, uid, 'Device refused', 'Already logged in on ' || v_in_use || ' devices (limit ' || v_max || ' for ' || v_role || '): ' || coalesce(v_name, 'a device'));
      return jsonb_build_object('ok', false, 'reason', 'too_many', 'limit', v_max, 'role', v_role, 'devices', v_list);
    end if;
  end if;

  if s.session_id is null then
    insert into public.kiro_sessions (session_id, user_id, company_id, role, device_id, device_name)
    values (sid, uid, p_company, v_role, p_device_id, v_name);
  else
    update public.kiro_sessions set device_id = p_device_id, device_name = coalesce(v_name, device_name), last_seen_at = now() where session_id = sid;
  end if;
  select * into s from public.kiro_sessions where session_id = sid;
  return jsonb_build_object('ok', true, 'role', s.role, 'limited', v_max is not null, 'limit', v_max, 'signed_in_at', s.signed_in_at,
    'ended', to_jsonb(v_ended));
end $$;
revoke all on function public.session_claim(uuid, text, text, uuid) from public, anon;
grant execute on function public.session_claim(uuid, text, text, uuid) to authenticated;

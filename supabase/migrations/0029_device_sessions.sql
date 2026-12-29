-- 0029_device_sessions.sql  (KIRO, 29 Dec 2026). Safe to run twice.
-- Owner decisions, 29 Dec 2026:
--   1. An owner login works on at most 3 devices at a time. On a 4th device the owner picks one of the 3 to sign out.
--   2. A staff login works on 1 device at a time. Signing in on a new device signs the old one out at once.
--   3. The owner signs in with credentials (email or mobile + password) again every 30 days on each device.
--      In between, the passcode on the device is enough (the app handles the passcode; the server handles the 30 days).
--   4. Helpers with only a passcode on a shared, signed-in device are not logins, so they are not counted.
-- How: every sign-in is a Supabase Auth session with its own id (the JWT claim "session_id"). The app "claims" its
-- session for the shop right after signing in. my_role_in() (used by every rule, sync and the live channel) now also
-- refuses a session that was signed out, or an owner session older than 30 days. A signed-out session is also removed
-- from auth.sessions, so it can never get a new token.
-- Devices joined by QR (anonymous sign-in, 0014) are linked to one person each and are not limited here.
-- Changeover: sessions that were never claimed (apps older than v3.13.0) keep working until kiro_session_rule.strict_from
-- (3 days after this file first runs). After that the app must claim its session, or it is refused.
-- Needs 0007 (staff, companies, audit_log), 0022, 0025.

-- ---------------------------------------------------------------- tables
create table if not exists public.kiro_sessions (
  session_id   uuid primary key,
  user_id      uuid not null,
  company_id   uuid not null references public.companies(id) on delete cascade,
  role         text not null,
  device_id    text not null check (device_id ~ '^[A-Za-z0-9_-]{8,64}$'),
  device_name  text check (char_length(coalesce(device_name, '')) <= 60),
  signed_in_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now(),
  ended_at     timestamptz,
  ended_reason text check (ended_reason is null or ended_reason in ('signed_out', 'signed_in_elsewhere', 'removed_by_owner', 'signed_in_again', 'month')),
  ended_by     uuid
);
create index if not exists kiro_sessions_user_live on public.kiro_sessions (user_id) where ended_at is null;
alter table public.kiro_sessions enable row level security;   -- no policies: only the functions below read or write it
revoke all on public.kiro_sessions from public, anon, authenticated;

create table if not exists public.kiro_session_rule (id int primary key default 1 check (id = 1), strict_from timestamptz not null);
alter table public.kiro_session_rule enable row level security;
revoke all on public.kiro_session_rule from public, anon, authenticated;
insert into public.kiro_session_rule (id, strict_from) values (1, now() + interval '3 days') on conflict (id) do nothing;

-- ---------------------------------------------------------------- helpers
create or replace function public.kiro_jwt_session() returns uuid
language plpgsql stable set search_path = public, pg_temp as $$
declare v text := auth.jwt() ->> 'session_id';
begin
  if v is null or v !~ '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$' then return null; end if;
  return v::uuid;
end $$;

-- Is the caller's sign-in still good? Signed out, or an owner past 30 days: no.
create or replace function public.kiro_session_ok() returns boolean
language plpgsql stable security definer set search_path = public, pg_temp as $$
declare sid uuid := public.kiro_jwt_session(); s public.kiro_sessions;
begin
  if auth.uid() is null then return true; end if;                                    -- nothing to check (no user)
  if coalesce((auth.jwt() ->> 'is_anonymous')::boolean, false) then return true; end if;   -- QR-joined device
  if sid is not null then select * into s from public.kiro_sessions where session_id = sid; end if;
  if s.session_id is null then return now() < (select strict_from from public.kiro_session_rule where id = 1); end if;
  if s.ended_at is not null then return false; end if;
  if s.role = 'owner' and s.signed_in_at < now() - interval '30 days' then return false; end if;
  return true;
end $$;
revoke all on function public.kiro_session_ok() from public, anon;
grant execute on function public.kiro_session_ok() to authenticated;

-- The role check every rule uses, now with the session check (same signature and answer as before otherwise).
create or replace function public.my_role_in(p_company uuid) returns text
language sql stable security definer set search_path = public, pg_temp as $$
  select role from public.staff where user_id = auth.uid() and company_id = p_company and active and public.kiro_session_ok() limit 1
$$;

-- Ends sessions: marks them, removes them from Supabase Auth (no new tokens), writes the activity log.
create or replace function public.kiro_end_sessions(p_ids uuid[], p_reason text, p_by uuid) returns int
language plpgsql security definer set search_path = public, pg_temp as $$
declare n int := 0; r record;
begin
  for r in update public.kiro_sessions set ended_at = now(), ended_reason = p_reason, ended_by = p_by
           where session_id = any(p_ids) and ended_at is null returning company_id, device_name, role loop
    n := n + 1;
    insert into public.audit_log (company_id, actor_user_id, action, detail)
    values (r.company_id, p_by, 'Device signed out', coalesce(nullif(r.device_name, ''), 'A device') || ' (' || r.role || '): ' ||
      case p_reason when 'signed_in_elsewhere' then 'signed in on another device'
                    when 'removed_by_owner' then 'signed out by the owner to make room for a new device'
                    when 'signed_in_again' then 'signed in again on the same device'
                    when 'month' then 'monthly sign-in due'
                    else 'signed out' end);
  end loop;
  begin
    delete from auth.sessions where id = any(p_ids);
  exception when others then null;   -- the KIRO check above already refuses them; this only stops new tokens
  end;
  return n;
end $$;
revoke all on function public.kiro_end_sessions(uuid[], text, uuid) from public, anon, authenticated;

-- ---------------------------------------------------------------- claim (right after signing in)
-- p_replace: one of the owner's own sessions to sign out, picked by the owner when 3 devices are already in use.
create or replace function public.session_claim(p_company uuid, p_device_id text, p_device_name text, p_replace uuid default null) returns jsonb
language plpgsql security definer set search_path = public, pg_temp as $$
declare
  sid uuid := public.kiro_jwt_session(); uid uuid := auth.uid(); v_role text; s public.kiro_sessions;
  v_name text := nullif(left(regexp_replace(btrim(coalesce(p_device_name, '')), '[\u0000-\u001f<>]', '', 'g'), 60), '');
  v_others uuid[]; v_ended uuid[] := '{}'; v_list jsonb;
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
  if s.session_id is not null and s.role = 'owner' and s.signed_in_at < now() - interval '30 days' then
    perform public.kiro_end_sessions(array[sid], 'month', uid);
    return jsonb_build_object('ok', false, 'reason', 'month');
  end if;

  -- The same device signing in again replaces its old sign-in (never counted twice).
  select coalesce(array_agg(session_id), '{}') into v_others from public.kiro_sessions
   where user_id = uid and ended_at is null and session_id <> sid and device_id = p_device_id;
  if cardinality(v_others) > 0 then perform public.kiro_end_sessions(v_others, 'signed_in_again', uid); v_ended := v_ended || v_others; end if;
  -- Old owner sign-ins past 30 days do not count, and are closed.
  select coalesce(array_agg(session_id), '{}') into v_others from public.kiro_sessions
   where user_id = uid and ended_at is null and session_id <> sid and role = 'owner' and signed_in_at < now() - interval '30 days';
  if cardinality(v_others) > 0 then perform public.kiro_end_sessions(v_others, 'month', uid); end if;

  if v_role = 'owner' then
    if p_replace is not null then
      if not exists (select 1 from public.kiro_sessions where session_id = p_replace and user_id = uid and ended_at is null and session_id <> sid) then
        return jsonb_build_object('ok', false, 'reason', 'pick_gone');
      end if;
      perform public.kiro_end_sessions(array[p_replace], 'removed_by_owner', uid); v_ended := v_ended || p_replace;
    end if;
    select jsonb_agg(jsonb_build_object('session_id', session_id, 'device_name', coalesce(device_name, 'A device'),
             'signed_in_at', signed_in_at, 'last_seen_at', last_seen_at) order by last_seen_at desc)
      into v_list from public.kiro_sessions where user_id = uid and ended_at is null and session_id <> sid;
    if coalesce(jsonb_array_length(v_list), 0) >= 3 then
      return jsonb_build_object('ok', false, 'reason', 'pick', 'limit', 3, 'devices', v_list);
    end if;
  else
    select coalesce(array_agg(session_id), '{}') into v_others from public.kiro_sessions
     where user_id = uid and ended_at is null and session_id <> sid;
    if cardinality(v_others) > 0 then perform public.kiro_end_sessions(v_others, 'signed_in_elsewhere', uid); v_ended := v_ended || v_others; end if;
  end if;

  if s.session_id is null then
    insert into public.kiro_sessions (session_id, user_id, company_id, role, device_id, device_name)
    values (sid, uid, p_company, v_role, p_device_id, v_name);
  else
    update public.kiro_sessions set device_id = p_device_id, device_name = coalesce(v_name, device_name), last_seen_at = now() where session_id = sid;
  end if;
  select * into s from public.kiro_sessions where session_id = sid;
  return jsonb_build_object('ok', true, 'role', s.role, 'limited', true, 'signed_in_at', s.signed_in_at,
    'renew_at', case when s.role = 'owner' then s.signed_in_at + interval '30 days' end,
    'ended', to_jsonb(v_ended));
end $$;
revoke all on function public.session_claim(uuid, text, text, uuid) from public, anon;
grant execute on function public.session_claim(uuid, text, text, uuid) to authenticated;

-- ---------------------------------------------------------------- the app asks: is my sign-in still good, and why not?
create or replace function public.session_state() returns jsonb
language plpgsql security definer set search_path = public, pg_temp as $$
declare sid uuid := public.kiro_jwt_session(); s public.kiro_sessions;
begin
  if auth.uid() is null then return jsonb_build_object('ok', false, 'reason', 'signed_out'); end if;
  if coalesce((auth.jwt() ->> 'is_anonymous')::boolean, false) then return jsonb_build_object('ok', true, 'limited', false); end if;
  if sid is not null then select * into s from public.kiro_sessions where session_id = sid; end if;
  if s.session_id is null then
    return jsonb_build_object('ok', public.kiro_session_ok(), 'claimed', false, 'reason', case when public.kiro_session_ok() then null else 'claim' end);
  end if;
  if s.ended_at is not null then return jsonb_build_object('ok', false, 'claimed', true, 'reason', s.ended_reason, 'at', s.ended_at); end if;
  if s.role = 'owner' and s.signed_in_at < now() - interval '30 days' then return jsonb_build_object('ok', false, 'claimed', true, 'reason', 'month'); end if;
  if s.last_seen_at < now() - interval '5 minutes' then update public.kiro_sessions set last_seen_at = now() where session_id = sid; end if;
  return jsonb_build_object('ok', true, 'claimed', true, 'role', s.role,
    'renew_at', case when s.role = 'owner' then s.signed_in_at + interval '30 days' end);
end $$;
revoke all on function public.session_state() from public, anon;
grant execute on function public.session_state() to authenticated;

-- Log out on this device.
create or replace function public.session_sign_out() returns jsonb
language plpgsql security definer set search_path = public, pg_temp as $$
declare sid uuid := public.kiro_jwt_session();
begin
  if auth.uid() is null or sid is null then return jsonb_build_object('ok', true); end if;
  perform public.kiro_end_sessions(array[sid], 'signed_out', auth.uid());
  return jsonb_build_object('ok', true);
end $$;
revoke all on function public.session_sign_out() from public, anon;
grant execute on function public.session_sign_out() to authenticated;

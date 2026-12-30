-- 0031_no_device_limits.sql  (KIRO, 30 Dec 2026). Safe to run twice.
-- Owner decision, 30 Dec 2026 (replaces the limits in 0029): log in on ANY device with username/email and password.
--   * No device count: owner and staff may be logged in on as many devices as they like.
--   * No monthly password: a log-in stays until someone logs out of that device.
-- What stays from 0029: each log-in is still recorded (session_claim), "Log out of this device" still ends it at once,
-- a device that logs in again replaces its own old log-in, and a signed-out log-in is refused everywhere.
-- p_replace is still accepted (older apps send it) and simply signs that one device out.
-- Needs 0029.

create or replace function public.kiro_session_ok() returns boolean
language plpgsql stable security definer set search_path = public, pg_temp as $$
declare sid uuid := public.kiro_jwt_session(); s public.kiro_sessions;
begin
  if auth.uid() is null then return true; end if;                                    -- nothing to check (no user)
  if coalesce((auth.jwt() ->> 'is_anonymous')::boolean, false) then return true; end if;   -- QR-joined device
  if sid is not null then select * into s from public.kiro_sessions where session_id = sid; end if;
  if s.session_id is null then return now() < (select strict_from from public.kiro_session_rule where id = 1); end if;
  if s.ended_at is not null then return false; end if;
  return true;
end $$;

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

  -- The same device signing in again replaces its old sign-in (never counted twice).
  select coalesce(array_agg(session_id), '{}') into v_others from public.kiro_sessions
   where user_id = uid and ended_at is null and session_id <> sid and device_id = p_device_id;
  if cardinality(v_others) > 0 then perform public.kiro_end_sessions(v_others, 'signed_in_again', uid); v_ended := v_ended || v_others; end if;
  -- A device picked by hand (older apps) is signed out; nothing else is limited.
  if p_replace is not null and exists (select 1 from public.kiro_sessions where session_id = p_replace and user_id = uid and ended_at is null and session_id <> sid) then
    perform public.kiro_end_sessions(array[p_replace], 'removed_by_owner', uid); v_ended := v_ended || p_replace;
  end if;

  if s.session_id is null then
    insert into public.kiro_sessions (session_id, user_id, company_id, role, device_id, device_name)
    values (sid, uid, p_company, v_role, p_device_id, v_name);
  else
    update public.kiro_sessions set device_id = p_device_id, device_name = coalesce(v_name, device_name), last_seen_at = now() where session_id = sid;
  end if;
  select * into s from public.kiro_sessions where session_id = sid;
  return jsonb_build_object('ok', true, 'role', s.role, 'limited', false, 'signed_in_at', s.signed_in_at,
    'ended', to_jsonb(v_ended));
end $$;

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
  if s.last_seen_at < now() - interval '5 minutes' then update public.kiro_sessions set last_seen_at = now() where session_id = sid; end if;
  return jsonb_build_object('ok', true, 'claimed', true, 'role', s.role);
end $$;

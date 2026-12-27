-- 0025 Staff logins: username + 6-digit passcode (owner decisions 27 Dec 2026). Safe to run twice.
-- The owner (or a manager, for cashiers, captains and kitchen) opens Staff in the KIRO app and taps "Make login".
-- The server makes a username from the first name and the shop number (ravi12) and a random 6-digit passcode, and
-- shows them once. Only a bcrypt hash of the passcode is kept (the same column as the shop PIN, so the passcode also
-- unlocks the screen on a shop device).
-- Signing in goes through the Edge Function "staff" (no login needed to call it): it asks staff_login_check, which
-- locks the login for 15 minutes after 5 wrong passcodes; the owner can unlock it sooner. The passcode is never the
-- account's password (that is a long random one nobody knows), so a sign-in can never skip the lock.
-- Needs 0007 (staff.pin_hash, pin_failed, pin_locked_until), 0013 (shop_no), 0022 (roles).

-- ---------------------------------------------------------------- the username
alter table public.staff add column if not exists username text;
alter table public.staff drop constraint if exists staff_username_ok;
alter table public.staff add constraint staff_username_ok check (username is null or username ~ '^[a-z][a-z0-9]{2,23}$');
create unique index if not exists staff_username_unique on public.staff (username) where username is not null;
-- The owner sees usernames and whether a login is locked (never the hash).
grant select (username, pin_failed) on public.staff to authenticated;

-- ---------------------------------------------------------------- helpers
-- A username from a first name and a shop number: "Ravi Kumar" + KR-IN-00012 -> ravi12; ravi12b, ravi12c... if taken.
-- Never looks like a demo username (demo1234).
create or replace function public.staff_username_for(p_name text, p_shop_no text) returns text
language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare
  v_first text := left(regexp_replace(lower(split_part(btrim(coalesce(p_name, '')), ' ', 1)), '[^a-z]', '', 'g'), 12);
  v_num text := ltrim(regexp_replace(coalesce(p_shop_no, ''), '[^0-9]', '', 'g'), '0');
  v_base text; v_try text; i int := 0;
begin
  if char_length(v_first) < 2 then v_first := 'staff'; end if;
  if v_first like 'demo%' then v_first := 's' || v_first; end if;
  v_base := left(v_first || coalesce(nullif(v_num, ''), '0'), 22);
  v_try := v_base;
  while exists (select 1 from public.staff where username = v_try) loop
    i := i + 1;
    if i > 25 then v_try := left(v_base, 18) || lpad((floor(random() * 10000))::int::text, 4, '0');
    else v_try := v_base || chr(97 + i); end if;                         -- ravi12b, ravi12c ...
    if i > 60 then raise exception 'username_busy: try again' using errcode = '55000'; end if;
  end loop;
  return v_try;
end $$;

-- A random 6-digit passcode that is not easy to guess (no 111111, 123456, 654321, 121212 ...).
create or replace function public.staff_new_passcode() returns text
language plpgsql volatile security definer set search_path = public, extensions, pg_temp as $$
declare v text; b bytea; n bigint;
begin
  loop
    b := extensions.gen_random_bytes(4);
    n := (get_byte(b, 0)::bigint << 24) + (get_byte(b, 1) << 16) + (get_byte(b, 2) << 8) + get_byte(b, 3);
    if n >= 4294000000 then continue; end if;                            -- no bias towards small numbers
    v := lpad((n % 1000000)::text, 6, '0');
    exit when v !~ '^(.)\1+$' and v not in ('123456','234567','345678','456789','987654','876543','765432','654321','012345','543210')
      and v !~ '^(..)\1\1$' and v !~ '^(...)\1$';
  end loop;
  return v;
end $$;
revoke all on function public.staff_username_for(text, text) from public, anon, authenticated;
revoke all on function public.staff_new_passcode() from public, anon, authenticated;

-- Who may make, reset, unlock or end a login for this role: the owner for anyone (not another owner), a manager
-- for cashiers, captains and kitchen.
create or replace function public.staff_login_allowed(p_company uuid, p_role text) returns boolean
language sql stable security definer set search_path = public, pg_temp as $$
  select p_role in ('manager','cashier','waiter','kitchen','accountant','auditor','inventory') and (
    public.is_owner_of(p_company) or (public.is_manager_of(p_company) and p_role in ('cashier','waiter','kitchen')))
$$;
revoke all on function public.staff_login_allowed(uuid, text) from public, anon;

-- ---------------------------------------------------------------- owner: make or reset a login
-- p_app_id: the person's id in the KIRO app. Makes the online staff record the first time, keeps the username after
-- that, and always gives a NEW passcode (so this is also "reset passcode"). Returns the passcode once.
create or replace function public.staff_make_login(p_company uuid, p_app_id text, p_name text, p_role text) returns jsonb
language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare s public.staff; v_name text := btrim(coalesce(p_name, '')); v_code text; v_user text; v_shop text;
begin
  if auth.uid() is null then raise exception 'not_allowed' using errcode = '42501'; end if;
  if coalesce(p_app_id, '') !~ '^[A-Za-z0-9_-]{1,80}$' then raise exception 'invalid_input: staff id' using errcode = '22023'; end if;
  if char_length(v_name) not between 1 and 60 then raise exception 'invalid_input: type a name (up to 60 letters)' using errcode = '22023'; end if;
  if not public.staff_login_allowed(p_company, p_role) then raise exception 'not_allowed' using errcode = '42501'; end if;
  if not public.company_active(p_company) then raise exception 'plan_ended: the plan has ended' using errcode = '42501'; end if;
  select shop_no into v_shop from public.companies where id = p_company;
  select * into s from public.staff where company_id = p_company and app_id = p_app_id for update;
  if found and not public.staff_login_allowed(p_company, s.role) then raise exception 'not_allowed' using errcode = '42501'; end if;
  v_code := public.staff_new_passcode();
  if not found then
    v_user := public.staff_username_for(v_name, v_shop);
    insert into public.staff (company_id, name, role, app_id, active, username, pin_hash, pin_failed, pin_locked_until)
    values (p_company, v_name, p_role, p_app_id, true, v_user, extensions.crypt(v_code, extensions.gen_salt('bf', 10)), 0, null)
    returning * into s;
  else
    v_user := coalesce(s.username, public.staff_username_for(v_name, v_shop));
    update public.staff set name = v_name, role = p_role, active = true, username = v_user,
      pin_hash = extensions.crypt(v_code, extensions.gen_salt('bf', 10)), pin_failed = 0, pin_locked_until = null
    where id = s.id returning * into s;
  end if;
  return jsonb_build_object('staff_id', s.id, 'username', v_user, 'passcode', v_code);
end $$;
revoke all on function public.staff_make_login(uuid, text, text, text) from public, anon;
grant execute on function public.staff_make_login(uuid, text, text, text) to authenticated;

-- Unlock after wrong passcodes, or end a login (the person left). Same permission rule.
create or replace function public.staff_login_action(p_company uuid, p_app_id text, p_action text) returns jsonb
language plpgsql security definer set search_path = public, pg_temp as $$
declare s public.staff;
begin
  if auth.uid() is null then raise exception 'not_allowed' using errcode = '42501'; end if;
  select * into s from public.staff where company_id = p_company and app_id = p_app_id for update;
  if not found then raise exception 'not_found: this person has no login yet' using errcode = 'P0002'; end if;
  if not public.staff_login_allowed(p_company, s.role) then raise exception 'not_allowed' using errcode = '42501'; end if;
  if p_action = 'unlock' then
    update public.staff set pin_failed = 0, pin_locked_until = null where id = s.id;
    insert into public.audit_log (company_id, actor_user_id, action, detail) values (p_company, auth.uid(), 'Staff login unlocked', s.name);
  elsif p_action = 'end' then
    update public.staff set active = false where id = s.id;
  else raise exception 'invalid_input: unlock or end' using errcode = '22023'; end if;
  return jsonb_build_object('ok', true);
end $$;
revoke all on function public.staff_login_action(uuid, text, text) from public, anon;
grant execute on function public.staff_login_action(uuid, text, text) to authenticated;

-- What the Staff page shows: username, locked or not, last seen. Never the hash.
create or replace function public.staff_logins(p_company uuid) returns jsonb
language sql stable security definer set search_path = public, pg_temp as $$
  select coalesce(jsonb_agg(jsonb_build_object('app_id', app_id, 'username', username, 'role', role, 'active', active,
           'locked_until', case when pin_locked_until > now() then pin_locked_until end, 'last_seen_at', last_seen_at) order by name), '[]'::jsonb)
    from public.staff
   where company_id = p_company and username is not null and public.is_manager_of(p_company)
$$;
revoke all on function public.staff_logins(uuid) from public, anon;
grant execute on function public.staff_logins(uuid) to authenticated;

-- ---------------------------------------------------------------- the sign-in check (Edge Function only)
-- Same answer for an unknown username and a wrong passcode, and a hash is checked either way, so the answer and the
-- time taken do not tell which usernames exist. 5 wrong passcodes lock the login for 15 minutes.
create or replace function public.staff_login_check(p_username text, p_passcode text) returns jsonb
language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare s public.staff; v_ok boolean; v_shop text; v_user text := lower(btrim(coalesce(p_username, '')));
begin
  select * into s from public.staff where username = v_user and v_user <> '' for update;
  if not found or not s.active or s.pin_hash is null then
    perform extensions.crypt(coalesce(p_passcode, ''), extensions.gen_salt('bf', 10));   -- same work as a real check
    return jsonb_build_object('ok', false, 'reason', 'wrong');
  end if;
  if s.pin_locked_until is not null and s.pin_locked_until > now() then
    return jsonb_build_object('ok', false, 'reason', 'locked', 'locked_until', s.pin_locked_until);
  end if;
  v_ok := coalesce(p_passcode, '') ~ '^[0-9]{6}$' and extensions.crypt(p_passcode, s.pin_hash) = s.pin_hash;
  if not v_ok then
    if s.pin_failed + 1 >= 5 then
      update public.staff set pin_failed = 0, pin_locked_until = now() + interval '15 minutes' where id = s.id;
      return jsonb_build_object('ok', false, 'reason', 'locked', 'locked_until', now() + interval '15 minutes');
    end if;
    update public.staff set pin_failed = s.pin_failed + 1 where id = s.id;
    return jsonb_build_object('ok', false, 'reason', 'wrong', 'tries_left', 5 - (s.pin_failed + 1));
  end if;
  update public.staff set pin_failed = 0, pin_locked_until = null where id = s.id and (pin_failed <> 0 or pin_locked_until is not null);
  select shop_no into v_shop from public.companies where id = s.company_id;
  return jsonb_build_object('ok', true, 'staff_id', s.id, 'company_id', s.company_id, 'shop_no', v_shop, 'user_id', s.user_id,
    'role', s.role, 'name', s.name, 'app_id', s.app_id, 'shop_active', public.company_active(s.company_id));
end $$;
-- Links the staff record to the sign-in account the Edge Function made for it (once).
create or replace function public.staff_link_user(p_staff uuid, p_user uuid) returns void
language sql security definer set search_path = public, pg_temp as $$
  update public.staff set user_id = p_user where id = p_staff and user_id is null
$$;
revoke all on function public.staff_login_check(text, text) from public, anon, authenticated;
revoke all on function public.staff_link_user(uuid, uuid) from public, anon, authenticated;
grant execute on function public.staff_login_check(text, text) to service_role;
grant execute on function public.staff_link_user(uuid, uuid) to service_role;
-- The account id for a staff sign-in address (only s-...@staff.kirobill.com), for a retry after a cut connection.
create or replace function public.staff_login_user_id(p_email text) returns uuid
language sql stable security definer set search_path = public, auth, pg_temp as $$
  select id from auth.users where lower(email) = lower(p_email) and lower(p_email) like 's-%@staff.kirobill.com' limit 1
$$;
revoke all on function public.staff_login_user_id(text) from public, anon, authenticated;
grant execute on function public.staff_login_user_id(text) to service_role;

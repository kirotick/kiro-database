-- 0023_handout_logins.sql  (KIRO, 26 Dec 2026)
-- Owner request 26 Dec 2026: from the founder portal, give a KIRO team member, or a demo, a USERNAME and ONE PASSWORD.
--   KIRO team: the founder types a username, name and role. The server makes the login and a strong one-time password,
--     shown once to the founder to hand over. On first sign-in the person must set their own password (so the founder
--     no longer knows it) and then the authenticator app, as every portal login does. Until they change it, the
--     portal gives them nothing (platform_role is empty).
--   Demos: the KIRO team makes a demo shop in one step: a demo username and password for the KIRO app, Pro features,
--     sample menu, ending by itself after 1 to 14 days. A demo can never take real money (no payment account can be
--     connected) and can be ended or given a new password at any time.
-- Logins are made by the Edge Function "team" (service role); these functions give the role and keep the records.
-- Usernames are kept as addresses on KIRO's own domain that receive no mail: <username>@team.kirobill.com and
-- <username>@demo.kirobill.com. No email is ever sent to them. Needs 0011, 0012, 0014, 0019. Safe to run twice.

-- ---------------------------------------------------------------- 1. KIRO team logins by username
alter table public.platform_admins add column if not exists username text;
alter table public.platform_admins add column if not exists must_change_password boolean not null default false;
alter table public.platform_admins drop constraint if exists platform_admins_username_ok;
alter table public.platform_admins add constraint platform_admins_username_ok check (username is null or username ~ '^[a-z0-9][a-z0-9._-]{2,29}$');
create unique index if not exists platform_admins_username on public.platform_admins (username) where username is not null;

-- The portal gives nothing to a login that still has its handed-out password.
create or replace function public.platform_role() returns text
language sql stable security definer set search_path = public, pg_temp as $$
  select pa.role from public.platform_admins pa
  where pa.user_id = auth.uid() and coalesce(auth.jwt() ->> 'aal', 'aal1') = 'aal2' and not pa.must_change_password
$$;

-- Founder: give a username login its portal role. The login itself was just made by the "team" function.
create or replace function public.admin_add_team_login(p_user uuid, p_username text, p_role text, p_name text) returns jsonb
language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare v_user text := lower(btrim(coalesce(p_username, ''))); v_email text;
begin
  perform public.portal_need(array['founder']);
  if v_user !~ '^[a-z0-9][a-z0-9._-]{2,29}$' then raise exception 'invalid_input: username is 3 to 30 small letters, numbers, dot, dash or underscore' using errcode = '22023'; end if;
  if p_role not in ('founder','ceo','cmo','team') then raise exception 'invalid_input: role must be founder, ceo, cmo or team' using errcode = '22023'; end if;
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
revoke all on function public.admin_add_team_login(uuid, text, text, text) from public, anon;
grant execute on function public.admin_add_team_login(uuid, text, text, text) to authenticated;

-- Founder: a new one-time password for a username login (forgotten password). They must change it again.
create or replace function public.admin_team_reset(p_user uuid) returns jsonb
language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare a public.platform_admins;
begin
  perform public.portal_need(array['founder']);
  select * into a from public.platform_admins where user_id = p_user;
  if not found or a.username is null then raise exception 'not_found: only username logins get a new password here' using errcode = 'P0002'; end if;
  if p_user = auth.uid() then raise exception 'not_allowed: change your own password in your account, not here' using errcode = '42501'; end if;
  update public.platform_admins set must_change_password = true where user_id = p_user;
  perform public.portal_log('team password reset', a.username, a.name || ': a new one-time password was made.');
  return jsonb_build_object('ok', true, 'username', a.username);
end $$;
revoke all on function public.admin_team_reset(uuid) from public, anon;
grant execute on function public.admin_team_reset(uuid) to authenticated;

-- Only the server (after it really set the new password) clears the flag.
drop function if exists public.team_password_changed(uuid);
create or replace function public.team_password_changed(p_user uuid) returns jsonb
language plpgsql volatile security definer set search_path = public, pg_temp as $$
begin
  update public.platform_admins set must_change_password = false where user_id = p_user and must_change_password;
  if found then
    -- called by the server (no signed-in caller), so the person themselves is recorded as the one who did it
    insert into public.platform_admin_audit (actor, actor_role, action, target, detail)
    values (p_user, 'self', 'team password set', coalesce((select username from public.platform_admins where user_id = p_user), ''), 'Set their own password.');
  end if;
  return jsonb_build_object('ok', true);
end $$;
revoke all on function public.team_password_changed(uuid) from public, anon, authenticated;

-- ---------------------------------------------------------------- 2. demos
alter table public.companies add column if not exists is_demo boolean not null default false;
create table if not exists public.demo_logins (
  company_id uuid primary key references public.companies(id) on delete cascade,
  user_id    uuid not null unique,
  username   text not null unique check (username ~ '^demo[0-9]{4,6}$'),
  created_by uuid not null,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  ended_at   timestamptz,
  note       text not null default '' check (char_length(note) <= 200)
);
alter table public.demo_logins enable row level security;   -- no policies: only through the functions here
revoke all on table public.demo_logins from public, anon, authenticated;
-- Who am I (any signed-in login, no two-step needed): is this a team login that must change its password, or a demo?
create or replace function public.my_login_status() returns jsonb
language plpgsql stable security definer set search_path = public, pg_temp as $$
declare a public.platform_admins; dm public.demo_logins;
begin
  if auth.uid() is null then return jsonb_build_object('kind', 'none'); end if;
  select * into a from public.platform_admins where user_id = auth.uid();
  if found then return jsonb_build_object('kind', 'team', 'user_id', auth.uid(), 'username', a.username, 'must_change_password', a.must_change_password, 'role', a.role); end if;
  select * into dm from public.demo_logins where user_id = auth.uid();
  if found then return jsonb_build_object('kind', 'demo', 'user_id', auth.uid(), 'username', dm.username, 'company_id', dm.company_id,
    'expires_at', dm.expires_at, 'ended', dm.ended_at is not null or dm.expires_at <= now()); end if;
  return jsonb_build_object('kind', 'other', 'user_id', auth.uid());
end $$;

grant execute on function public.my_login_status() to authenticated;
revoke all on function public.my_login_status() from public, anon;

-- KIRO team makes a demo shop for a demo login the "team" function just made.
create or replace function public.admin_create_demo(p_user uuid, p_username text, p_shop text, p_country text, p_type text, p_days int, p_note text)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare v_user text := lower(btrim(coalesce(p_username, ''))); v_email text; r jsonb; cid uuid; v_end timestamptz; who text;
begin
  who := public.portal_need(array['founder','ceo','cmo']);
  if v_user !~ '^demo[0-9]{4,6}$' then raise exception 'invalid_input: demo username' using errcode = '22023'; end if;
  if p_days is null or p_days not between 1 and 14 then raise exception 'invalid_input: a demo lasts 1 to 14 days' using errcode = '22023'; end if;
  select email into v_email from auth.users where id = p_user;
  if v_email is distinct from v_user || '@demo.kirobill.com' then raise exception 'invalid_input: this login was not made for that demo' using errcode = '22023'; end if;
  if exists (select 1 from public.staff where user_id = p_user) or exists (select 1 from public.platform_admins where user_id = p_user) then
    raise exception 'not_allowed: this login already has a place' using errcode = '42501';
  end if;
  -- admin_create_shop needs founder or CEO; a CMO or team member makes demos too, so the shop is made here directly
  -- through the same function with the caller's rights checked above.
  perform set_config('kiro.demo', 'on', true);
  r := public.admin_create_demo_shop(jsonb_build_object('name', coalesce(nullif(btrim(p_shop), ''), 'KIRO Demo Cafe'), 'owner_name', 'Demo owner',
         'owner_email', v_email, 'country_code', upper(coalesce(nullif(p_country, ''), 'IN')), 'outlet_type', coalesce(nullif(p_type, ''), 'restaurant')),
         'Demo ' || v_user || coalesce(': ' || nullif(left(btrim(p_note), 150), ''), ''));
  cid := (r ->> 'company_id')::uuid;
  v_end := now() + make_interval(days => p_days);
  update public.companies set is_demo = true, activated_at = now() where id = cid;
  update public.subscriptions set plan_code = 'pro', status = 'trial', current_period_end = v_end, trial_ends_at = v_end where company_id = cid;
  update public.staff set user_id = p_user where id = (r ->> 'owner_staff_id')::uuid;
  insert into public.demo_logins (company_id, user_id, username, created_by, expires_at, note) values (cid, p_user, v_user, auth.uid(), v_end, left(btrim(coalesce(p_note, '')), 200));
  perform public.portal_log('demo made', r ->> 'shop_no', v_user || ', ' || p_days || ' days, by ' || who || coalesce('. ' || nullif(left(btrim(p_note), 150), ''), ''));
  return jsonb_build_object('company_id', cid, 'shop_no', r ->> 'shop_no', 'username', v_user, 'expires_at', v_end);
end $$;
revoke all on function public.admin_create_demo(uuid, text, text, text, text, int, text) from public, anon;
grant execute on function public.admin_create_demo(uuid, text, text, text, text, int, text) to authenticated;

-- The shop part of a demo: the same steps as admin_create_shop, without its founder/CEO check (callers check rights).
create or replace function public.admin_create_demo_shop(p jsonb, p_reason text) returns jsonb
language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare d public.country_defaults; cid uuid; sid uuid; v_no text; v_name text := left(btrim(coalesce(p->>'name', '')), 80);
begin
  if current_setting('kiro.demo', true) is distinct from 'on' then raise exception 'not_allowed' using errcode = '42501'; end if;
  select * into d from public.country_defaults where country_code = upper(coalesce(p->>'country_code', ''));
  if not found then raise exception 'invalid_country' using errcode = '22023'; end if;
  if coalesce(p->>'outlet_type', '') not in ('restaurant','cafe','food_truck','cloud_kitchen','bar','bakery','qsr','other') then
    raise exception 'invalid_input: choose an outlet type' using errcode = '22023'; end if;
  insert into public.companies (name, country_code, outlet_type, currency_code, currency_minor_unit, currency_symbol, locale, timezone,
    date_format, tax_system, tax_label, prices_include_tax, receipt_title)
  values (v_name, d.country_code, p->>'outlet_type', d.currency_code, d.currency_minor_unit, d.currency_symbol, d.locale,
    d.default_timezone, d.date_format, d.tax_system, d.tax_label, d.prices_include_tax, d.receipt_title)
  returning id, shop_no into cid, v_no;
  insert into public.tax_rates (company_id, name, rate_bp, components, is_default)
  values (cid, 'Standard rate', public.taxes_total_bp(d.default_taxes), d.default_taxes, true);
  insert into public.subscriptions (company_id, plan_code, status, current_period_end, trial_ends_at) values (cid, 'pro', 'trial', now() + interval '1 day', now() + interval '1 day');
  insert into public.staff (company_id, email, name, role) values (cid, p->>'owner_email', left(coalesce(p->>'owner_name', 'Demo owner'), 40), 'owner') returning id into sid;
  insert into public.audit_log (company_id, actor_user_id, action, detail) values (cid, auth.uid(), 'Demo shop created by KIRO', v_name || '. ' || left(p_reason, 200));
  return jsonb_build_object('company_id', cid, 'shop_no', v_no, 'owner_staff_id', sid);
end $$;
revoke all on function public.admin_create_demo_shop(jsonb, text) from public, anon, authenticated;

-- The KIRO team's list of demos.
create or replace function public.admin_demos() returns table (company_id uuid, shop_no text, shop_name text, username text, created_at timestamptz,
  expires_at timestamptz, ended boolean, note text, last_seen_at timestamptz)
language plpgsql stable security definer set search_path = public, pg_temp as $$
begin
  perform public.portal_need(array['founder','ceo','cmo']);
  return query select dm.company_id, c.shop_no, c.name, dm.username, dm.created_at, dm.expires_at, (dm.ended_at is not null or dm.expires_at <= now()),
    dm.note, (select max(s.last_seen_at) from public.staff s where s.company_id = dm.company_id)
    from public.demo_logins dm join public.companies c on c.id = dm.company_id order by dm.created_at desc limit 200;
end $$;
revoke all on function public.admin_demos() from public, anon;
grant execute on function public.admin_demos() to authenticated;

-- End a demo now: its shop stops at once and its login can no longer open it.
create or replace function public.admin_end_demo(p_company uuid) returns jsonb
language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare dm public.demo_logins;
begin
  perform public.portal_need(array['founder','ceo','cmo']);
  select * into dm from public.demo_logins where company_id = p_company for update;
  if not found then raise exception 'not_found: demo' using errcode = 'P0002'; end if;
  update public.demo_logins set ended_at = coalesce(ended_at, now()) where company_id = p_company;
  update public.subscriptions set current_period_end = least(current_period_end, now()), trial_ends_at = least(trial_ends_at, now()) where company_id = p_company;
  perform public.portal_log('demo ended', (select shop_no from public.companies where id = p_company), dm.username);
  return jsonb_build_object('ok', true);
end $$;
revoke all on function public.admin_end_demo(uuid) from public, anon;
grant execute on function public.admin_end_demo(uuid) to authenticated;

-- A new password for a demo login (returns the login; the "team" function sets the password).
create or replace function public.admin_demo_reset(p_company uuid) returns jsonb
language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare dm public.demo_logins;
begin
  perform public.portal_need(array['founder','ceo','cmo']);
  select * into dm from public.demo_logins where company_id = p_company;
  if not found then raise exception 'not_found: demo' using errcode = 'P0002'; end if;
  if dm.ended_at is not null or dm.expires_at <= now() then raise exception 'not_allowed: this demo has ended' using errcode = '42501'; end if;
  perform public.portal_log('demo password reset', (select shop_no from public.companies where id = p_company), dm.username);
  return jsonb_build_object('ok', true, 'user_id', dm.user_id, 'username', dm.username);
end $$;
revoke all on function public.admin_demo_reset(uuid) from public, anon;
grant execute on function public.admin_demo_reset(uuid) to authenticated;

-- A demo never takes real money and is never turned into a customer's shop by a licence.
create or replace function public.tg_no_demo_payments() returns trigger
language plpgsql security definer set search_path = public, pg_temp as $$
begin
  if exists (select 1 from public.companies where id = new.company_id and is_demo) then
    raise exception 'not_allowed: a demo shop cannot connect a payment account' using errcode = '42501';
  end if;
  return new;
end $$;
revoke all on function public.tg_no_demo_payments() from public, anon, authenticated;
drop trigger if exists spa_no_demo on public.shop_payment_accounts;
create trigger spa_no_demo before insert or update on public.shop_payment_accounts for each row execute function public.tg_no_demo_payments();
drop trigger if exists op_no_demo on public.online_payments;
create trigger op_no_demo before insert on public.online_payments for each row execute function public.tg_no_demo_payments();

-- ---------------------------------------------------------------- 3. the founder's team list shows usernames too
drop function if exists public.admin_team();
create or replace function public.admin_team() returns table (user_id uuid, email text, name text, role text, added_at timestamptz, last_sign_in_at timestamptz,
  username text, must_change_password boolean)
language plpgsql stable security definer set search_path = public, pg_temp as $$
begin
  perform public.portal_need(array['founder']);
  return query select pa.user_id, u.email::text, pa.name, pa.role, pa.added_at, u.last_sign_in_at, pa.username, pa.must_change_password
    from public.platform_admins pa join auth.users u on u.id = pa.user_id order by pa.added_at;
end $$;
revoke all on function public.admin_team() from public, anon;
grant execute on function public.admin_team() to authenticated;

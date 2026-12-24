-- 0014_kiro_creates_shops_qr_devices.sql  (KIRO, 24 Dec 2026)
-- Owner decisions 24 Dec 2026:
--   1. Only the KIRO team creates shops. Public sign-up is closed (the website's "Start free trial" becomes a request).
--   2. The owner gets into the app by scanning a one-time QR that the founder portal shows (like WhatsApp linked devices).
--   3. Only the KIRO team adds devices: every phone or tablet that signs in to a shop is linked by a QR from the portal.
--   Phone OTP sign-in comes later (claim_staff stays in the database, closed for now, so it can be reopened).
--
-- How it works
--   * admin_create_shop: founder or CEO creates the shop, its plan and its owner (name + mobile or email). The shop gets
--     its KR-.. number (0013).
--   * admin_add_person: founder or CEO adds a manager, cashier, waiter or kitchen person who will have their own device.
--   * admin_device_invite: makes a one-time secret for one person, valid 15 minutes. The portal shows it as a QR
--     (KIRO1:<shop number>:<secret>). Only a SHA-256 of the secret is stored; making a new one cancels the old one.
--   * The app signs in anonymously (Supabase "anonymous sign-ins"), scans, and calls claim_device_invite. That links this
--     device's login to the person. From then on the normal rules (RLS, roles, plan) apply to that device.
--   * admin_unlink_device signs a device out of the shop at once (its login is detached from the person).
--   * People who share a counter device keep using PINs on that device, as before. Those PIN people are not devices.
-- Needs 0011 and 0013. Safe to run twice.

create table if not exists public.device_invites (
  id uuid primary key default gen_random_uuid(),
  company_id uuid not null references public.companies(id) on delete cascade,
  staff_id uuid not null references public.staff(id) on delete cascade,
  secret_hash bytea not null unique,
  expires_at timestamptz not null,
  used_at timestamptz, used_by uuid,
  cancelled_at timestamptz,
  created_by uuid not null, created_at timestamptz not null default now()
);
create index if not exists device_invites_staff on public.device_invites (staff_id);
alter table public.device_invites enable row level security;            -- no policies: only through the functions below
revoke all on table public.device_invites from public, anon, authenticated;

-- Wrong codes are counted per shop number, so nobody can keep guessing.
create table if not exists public.device_claim_failures (
  shop_no text not null, at timestamptz not null default now()
);
create index if not exists device_claim_failures_shop on public.device_claim_failures (shop_no, at);
alter table public.device_claim_failures enable row level security;
revoke all on table public.device_claim_failures from public, anon, authenticated;

-- ---------------------------------------------------------------- 1. public sign-up is closed
revoke all on function public.create_company_v2(jsonb) from public, anon, authenticated;
-- Linking a login by matching email or phone is closed too: every device comes through a KIRO QR.
-- (Reopen claim_staff for phone OTP later.)
revoke all on function public.claim_staff() from public, anon, authenticated;

-- ---------------------------------------------------------------- 2. KIRO team creates a shop
create or replace function public.admin_create_shop(p jsonb, p_reason text) returns jsonb
language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare
  d public.country_defaults; cid uuid; sid uuid; v_name text := btrim(coalesce(p->>'name', ''));
  v_owner text := btrim(coalesce(p->>'owner_name', '')); v_mobile text := nullif(btrim(coalesce(p->>'owner_mobile', '')), '');
  v_email text := nullif(lower(btrim(coalesce(p->>'owner_email', ''))), ''); v_plan text := coalesce(nullif(p->>'plan_code', ''), 'pro');
  v_status text := coalesce(nullif(p->>'status', ''), 'trial'); v_end timestamptz; v_no text;
begin
  perform public.portal_need(array['founder','ceo']);
  if char_length(btrim(coalesce(p_reason, ''))) < 3 then raise exception 'invalid_input: give a reason' using errcode = '22023'; end if;
  select * into d from public.country_defaults where country_code = upper(coalesce(p->>'country_code', ''));
  if not found then raise exception 'invalid_country' using errcode = '22023'; end if;
  if char_length(v_name) not between 1 and 80 then raise exception 'invalid_input: business name must be 1 to 80 characters' using errcode = '22023'; end if;
  if char_length(v_owner) not between 1 and 40 then raise exception 'invalid_input: owner name must be 1 to 40 characters' using errcode = '22023'; end if;
  if coalesce(p->>'outlet_type', '') not in ('restaurant','cafe','food_truck','cloud_kitchen','bar','bakery','qsr','other') then
    raise exception 'invalid_input: choose an outlet type' using errcode = '22023'; end if;
  if v_mobile is not null and v_mobile !~ '^[6-9][0-9]{9}$' then raise exception 'invalid_input: mobile must be a 10-digit Indian number' using errcode = '22023'; end if;
  if v_email is not null and v_email !~ '^[^@\s]+@[^@\s]+\.[^@\s]+$' then raise exception 'invalid_input: email is not valid' using errcode = '22023'; end if;
  if v_mobile is null and v_email is null then raise exception 'invalid_input: give the owner''s mobile or email' using errcode = '22023'; end if;
  if not exists (select 1 from public.plans where code = v_plan) then raise exception 'invalid_input: unknown plan' using errcode = '22023'; end if;
  if v_status not in ('trial','active') then raise exception 'invalid_input: status is trial or active' using errcode = '22023'; end if;
  v_end := case when v_status = 'trial' then now() + interval '3 days'
                else coalesce((p->>'period_end')::timestamptz, now() + interval '1 year') end;
  if v_end <= now() then raise exception 'invalid_input: end date must be in the future' using errcode = '22023'; end if;

  insert into public.companies (name, country_code, outlet_type, currency_code, currency_minor_unit, currency_symbol, locale, timezone,
    date_format, tax_system, tax_label, prices_include_tax, receipt_title)
  values (v_name, d.country_code, p->>'outlet_type', d.currency_code, d.currency_minor_unit, d.currency_symbol, d.locale,
    d.default_timezone, d.date_format, d.tax_system, d.tax_label, d.prices_include_tax, d.receipt_title)
  returning id, shop_no into cid, v_no;
  insert into public.tax_rates (company_id, name, rate_bp, components, is_default)
  values (cid, 'Standard rate', public.taxes_total_bp(d.default_taxes), d.default_taxes, true);
  insert into public.subscriptions (company_id, plan_code, status, current_period_end, trial_ends_at)
  values (cid, v_plan, v_status, v_end, case when v_status = 'trial' then v_end end);
  insert into public.staff (company_id, mobile, email, name, role) values (cid, v_mobile, v_email, v_owner, 'owner') returning id into sid;
  insert into public.audit_log (company_id, actor_user_id, action, detail)
  values (cid, auth.uid(), 'Company created by KIRO', v_name || ' (' || d.country_code || '), plan ' || v_plan || ' ' || v_status || '. Reason: ' || left(p_reason, 200));
  perform public.portal_log('shop created', v_no, v_name || ', ' || v_plan || ' ' || v_status || '. Reason: ' || left(p_reason, 200));
  return jsonb_build_object('company_id', cid, 'shop_no', v_no, 'owner_staff_id', sid, 'status', v_status, 'period_end', v_end);
end $$;
revoke all on function public.admin_create_shop(jsonb, text) from public, anon;
grant execute on function public.admin_create_shop(jsonb, text) to authenticated;

-- ---------------------------------------------------------------- 3. KIRO team adds a person who gets their own device
create or replace function public.admin_add_person(p_company uuid, p_name text, p_role text, p_mobile text, p_email text, p_reason text)
returns uuid
language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare sid uuid; v_mobile text := nullif(btrim(coalesce(p_mobile, '')), ''); v_email text := nullif(lower(btrim(coalesce(p_email, ''))), '');
begin
  perform public.portal_need(array['founder','ceo']);
  if char_length(btrim(coalesce(p_reason, ''))) < 3 then raise exception 'invalid_input: give a reason' using errcode = '22023'; end if;
  if not exists (select 1 from public.companies where id = p_company) then raise exception 'not_found: shop' using errcode = 'P0002'; end if;
  if p_role not in ('owner','manager','cashier','waiter','kitchen') then raise exception 'invalid_input: unknown role' using errcode = '22023'; end if;
  if char_length(btrim(coalesce(p_name, ''))) not between 1 and 40 then raise exception 'invalid_input: name must be 1 to 40 characters' using errcode = '22023'; end if;
  if v_mobile is not null and v_mobile !~ '^[6-9][0-9]{9}$' then raise exception 'invalid_input: mobile must be a 10-digit Indian number' using errcode = '22023'; end if;
  if v_email is not null and v_email !~ '^[^@\s]+@[^@\s]+\.[^@\s]+$' then raise exception 'invalid_input: email is not valid' using errcode = '22023'; end if;
  if v_mobile is null and v_email is null then raise exception 'invalid_input: give a mobile or an email' using errcode = '22023'; end if;
  insert into public.staff (company_id, mobile, email, name, role) values (p_company, v_mobile, v_email, btrim(p_name), p_role) returning id into sid;
  perform public.portal_log('person added', (select shop_no from public.companies where id = p_company),
    btrim(p_name) || ' (' || p_role || '). Reason: ' || left(p_reason, 200));
  return sid;
end $$;
revoke all on function public.admin_add_person(uuid, text, text, text, text, text) from public, anon;
grant execute on function public.admin_add_person(uuid, text, text, text, text, text) to authenticated;

-- ---------------------------------------------------------------- 4. one-time QR for one person's device
create or replace function public.admin_device_invite(p_staff uuid, p_reason text) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions, pg_temp as $$
declare s public.staff; v_no text; v_secret text; v_exp timestamptz := now() + interval '15 minutes';
begin
  perform public.portal_need(array['founder','ceo']);
  if char_length(btrim(coalesce(p_reason, ''))) < 3 then raise exception 'invalid_input: give a reason' using errcode = '22023'; end if;
  select * into s from public.staff where id = p_staff;
  if not found or not s.active then raise exception 'not_found: person' using errcode = 'P0002'; end if;
  if s.user_id is not null then raise exception 'already_linked: unlink the old device first' using errcode = '23505'; end if;
  select shop_no into v_no from public.companies where id = s.company_id;
  update public.device_invites set cancelled_at = now() where staff_id = p_staff and used_at is null and cancelled_at is null;
  -- 24 random bytes, URL-safe: 32 characters, about 192 bits. Shown once; only its SHA-256 is kept.
  v_secret := translate(rtrim(encode(gen_random_bytes(24), 'base64'), '='), '+/', '-_');
  insert into public.device_invites (company_id, staff_id, secret_hash, expires_at, created_by)
  values (s.company_id, p_staff, digest(v_secret, 'sha256'), v_exp, auth.uid());
  perform public.portal_log('device QR made', v_no, s.name || ' (' || s.role || '). Reason: ' || left(p_reason, 200));
  return jsonb_build_object('shop_no', v_no, 'person', s.name, 'role', s.role, 'expires_at', v_exp,
                            'qr', 'KIRO1:' || v_no || ':' || v_secret);
end $$;
revoke all on function public.admin_device_invite(uuid, text) from public, anon;
grant execute on function public.admin_device_invite(uuid, text) to authenticated;

-- ---------------------------------------------------------------- 5. the device scans the QR
-- Called by the app right after an anonymous sign-in. Works once, within 15 minutes, for a login that is not in a shop yet.
-- A wrong or old QR does not raise an error: it answers {"ok": false, "error": ...}. That way the wrong try is really
-- saved (an error would undo it), so 10 wrong tries for one shop number in 15 minutes stop all tries for that shop.
create or replace function public.claim_device_invite(p_qr text) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions, pg_temp as $$
declare v_uid uuid := auth.uid(); m text[]; v_no text; v_secret text; inv public.device_invites; s public.staff; n int;
begin
  if v_uid is null then raise exception 'not_signed_in' using errcode = '28000'; end if;
  m := regexp_match(coalesce(p_qr, ''), '^KIRO1:(KR-[A-Z]{2}-[0-9]{5,}):([A-Za-z0-9_-]{32})$');
  if m is null then raise exception 'invalid_qr: this is not a KIRO sign-in QR' using errcode = '22023'; end if;
  v_no := m[1]; v_secret := m[2];
  select count(*) into n from public.device_claim_failures where shop_no = v_no and at > now() - interval '15 minutes';
  if n >= 10 then return jsonb_build_object('ok', false, 'error', 'too_many_tries: wait 15 minutes, then ask KIRO for a new QR'); end if;
  if exists (select 1 from public.staff where user_id = v_uid) then raise exception 'already_linked: this device is already in a shop' using errcode = '23505'; end if;
  select i.* into inv from public.device_invites i join public.companies c on c.id = i.company_id
    where i.secret_hash = digest(v_secret, 'sha256') and c.shop_no = v_no
    for update of i;
  if not found or inv.used_at is not null or inv.cancelled_at is not null or inv.expires_at < now() then
    insert into public.device_claim_failures (shop_no) values (v_no);
    return jsonb_build_object('ok', false, 'error', 'invalid_qr: this QR has expired or was already used. Ask KIRO for a new one');
  end if;
  select * into s from public.staff where id = inv.staff_id for update;
  if not s.active or s.user_id is not null then
    insert into public.device_claim_failures (shop_no) values (v_no);
    return jsonb_build_object('ok', false, 'error', 'invalid_qr: ask KIRO for a new QR');
  end if;
  update public.device_invites set used_at = now(), used_by = v_uid where id = inv.id;
  update public.staff set user_id = v_uid where id = s.id;
  delete from public.device_claim_failures where shop_no = v_no;
  return jsonb_build_object('ok', true, 'company_id', s.company_id, 'shop_no', v_no, 'staff_id', s.id, 'name', s.name, 'role', s.role);
end $$;
revoke all on function public.claim_device_invite(text) from public, anon;
grant execute on function public.claim_device_invite(text) to authenticated;

-- ---------------------------------------------------------------- 6. people and devices of a shop, and unlinking
create or replace function public.admin_shop_people(p_company uuid) returns table (
  staff_id uuid, name text, role text, mobile text, email text, active boolean, device_linked boolean,
  last_sign_in_at timestamptz, invite_open_until timestamptz)
language plpgsql stable security definer set search_path = public, pg_temp as $$
begin
  perform public.portal_need(array['founder','ceo']);
  return query
  select st.id, st.name, st.role, st.mobile, st.email, st.active, st.user_id is not null,
    (select u.last_sign_in_at from auth.users u where u.id = st.user_id),
    (select max(i.expires_at) from public.device_invites i where i.staff_id = st.id and i.used_at is null and i.cancelled_at is null and i.expires_at > now())
  from public.staff st where st.company_id = p_company
  order by case st.role when 'owner' then 0 when 'manager' then 1 else 2 end, st.name;
end $$;
revoke all on function public.admin_shop_people(uuid) from public, anon;
grant execute on function public.admin_shop_people(uuid) to authenticated;

create or replace function public.admin_unlink_device(p_staff uuid, p_reason text) returns void
language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare s public.staff;
begin
  perform public.portal_need(array['founder','ceo']);
  if char_length(btrim(coalesce(p_reason, ''))) < 3 then raise exception 'invalid_input: give a reason' using errcode = '22023'; end if;
  select * into s from public.staff where id = p_staff;
  if not found then raise exception 'not_found: person' using errcode = 'P0002'; end if;
  update public.staff set user_id = null where id = p_staff;
  update public.device_invites set cancelled_at = now() where staff_id = p_staff and used_at is null and cancelled_at is null;
  perform public.portal_log('device unlinked', (select shop_no from public.companies where id = s.company_id),
    s.name || ' (' || s.role || '). Reason: ' || left(p_reason, 200));
end $$;
revoke all on function public.admin_unlink_device(uuid, text) from public, anon;
grant execute on function public.admin_unlink_device(uuid, text) to authenticated;

-- ---------------------------------------------------------------- 7. nobody links a login to a person except these functions
-- Owners and managers still add and change PIN people, but they cannot attach a login (a device) themselves:
-- a row may only get a user_id from inside KIRO's own functions (which run as the database owner), never straight
-- through the API (which runs as "authenticated"). Removing a login (setting it to null) stays allowed.
create or replace function public.tg_staff_login_guard() returns trigger
language plpgsql set search_path = public, pg_temp as $$
begin
  if new.user_id is not null and (tg_op = 'INSERT' or new.user_id is distinct from old.user_id)
     and current_user in ('authenticated', 'anon') then
    raise exception 'not_allowed: only KIRO links a device (scan the QR from KIRO)' using errcode = '42501';
  end if;
  return new;
end $$;
revoke all on function public.tg_staff_login_guard() from public, anon, authenticated;
drop trigger if exists staff_login_guard on public.staff;
create trigger staff_login_guard before insert or update of user_id on public.staff
  for each row execute function public.tg_staff_login_guard();

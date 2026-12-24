-- 0011_founder_portal.sql  (KIRO, 17 Dec 2026)
-- Founder portal: one place for the founder, the CEO and the CMO to watch KIRO: shops, sign-ups, trials, plan
-- payments, online payments and owners' accounts. Owner request 17 Dec 2026.
--
-- What it never shows: passwords or PINs. KIRO stores only one-way fingerprints of them (Supabase Auth bcrypt for
-- passwords, bcrypt pin_hash for PINs); they cannot be turned back into the password, by anyone. Instead the portal
-- can lock an account, unlock it, sign it out on every device, and send the owner a password-reset email.
-- It never shows a shop's bills, menu or customers (see E2EE-2026-12-15).
--
-- Roles (platform_admins.role):
--   founder  everything, including the team (adding the CEO and CMO) and the portal's own activity log
--   ceo      everything except the team and the portal log
--   cmo      growth numbers only: shops, sign-ups, trials, countries, plans. No money, no emails, no account actions
-- Every role needs two-step sign-in (authenticator code, aal2) in the session.
--
-- Also tightens 0007's policies: before this, any KIRO admin could read staff emails and write plans straight
-- through the API without the authenticator code. Now direct table access needs founder or CEO with aal2.
-- Safe to run twice. auth.users.email/phone are varchar on live, so they are cast to text where returned.

set search_path = public, pg_temp;

-- ---------------------------------------------------------------- roles
alter table public.platform_admins add column if not exists role text not null default 'founder';
alter table public.platform_admins add column if not exists name text;
alter table public.platform_admins add column if not exists added_at timestamptz not null default now();
alter table public.platform_admins add column if not exists added_by uuid;
alter table public.platform_admins drop constraint if exists platform_admins_role_ok;
alter table public.platform_admins add constraint platform_admins_role_ok check (role in ('founder','ceo','cmo'));

-- The signed-in person's portal role, only when they used two-step sign-in in this session; otherwise null.
create or replace function public.platform_role() returns text
language sql stable security definer set search_path = public, pg_temp as $$
  select pa.role from public.platform_admins pa
  where pa.user_id = auth.uid() and coalesce(auth.jwt() ->> 'aal', 'aal1') = 'aal2'
$$;
-- Full admins (founder, CEO). Used by the table policies of 0007; the CMO no longer passes them.
create or replace function public.is_platform_admin() returns boolean
language sql stable security definer set search_path = public, pg_temp as $$
  select exists (select 1 from public.platform_admins where user_id = auth.uid() and role in ('founder','ceo'))
$$;

-- ---------------------------------------------------------------- tighter policies (direct table access)
drop policy if exists subs_admin_write on public.subscriptions;
create policy subs_admin_write on public.subscriptions for all to authenticated
  using (public.is_platform_admin_mfa()) with check (public.is_platform_admin_mfa());
drop policy if exists subs_read on public.subscriptions;
create policy subs_read on public.subscriptions for select to authenticated
  using ((company_id in (select public.my_company_ids())) or public.is_platform_admin_mfa());
drop policy if exists staff_read on public.staff;
create policy staff_read on public.staff for select to authenticated
  using (((company_id in (select public.my_company_ids())) and public.company_active(company_id)) or public.is_platform_admin_mfa());
drop policy if exists companies_read on public.companies;
create policy companies_read on public.companies for select to authenticated
  using (((id in (select public.my_company_ids())) and public.company_active(id)) or public.is_platform_admin_mfa());
drop policy if exists audit_read on public.audit_log;
create policy audit_read on public.audit_log for select to authenticated
  using (public.is_manager_of(company_id) or public.is_platform_admin_mfa());

-- ---------------------------------------------------------------- the portal's own activity log (append only)
create table if not exists public.platform_admin_audit (
  id bigint generated always as identity primary key,
  actor uuid not null,
  actor_role text not null,
  action text not null,
  target text not null default '',
  detail text not null default '',
  at timestamptz not null default now()
);
alter table public.platform_admin_audit enable row level security;
revoke all on public.platform_admin_audit from anon, authenticated;   -- read only through admin_portal_log()

create or replace function public.portal_log(p_action text, p_target text, p_detail text) returns void
language sql security definer set search_path = public, pg_temp as $$
  insert into public.platform_admin_audit (actor, actor_role, action, target, detail)
  values (auth.uid(), coalesce(public.platform_role(), '?'), p_action, coalesce(p_target, ''), left(coalesce(p_detail, ''), 400))
$$;
revoke all on function public.portal_log(text, text, text) from public, anon, authenticated;

create or replace function public.portal_need(p_roles text[]) returns text
language plpgsql stable security definer set search_path = public, pg_temp as $$
declare r text := public.platform_role();
begin
  if r is null then raise exception 'not_allowed: KIRO portal with two-step sign-in only' using errcode = '42501'; end if;
  if not (r = any (p_roles)) then raise exception 'not_allowed: your portal role (%) cannot do this', r using errcode = '42501'; end if;
  return r;
end $$;
revoke all on function public.portal_need(text[]) from public, anon, authenticated;

-- ---------------------------------------------------------------- who am I
create or replace function public.admin_me() returns jsonb
language plpgsql stable security definer set search_path = public, pg_temp as $$
declare r text := public.portal_need(array['founder','ceo','cmo']);
begin
  return jsonb_build_object('role', r, 'name', (select name from public.platform_admins where user_id = auth.uid()),
    'email', (select email from auth.users where id = auth.uid()));
end $$;

-- ---------------------------------------------------------------- overview numbers
-- Growth numbers for everyone in the portal; money only for the founder and CEO.
create or replace function public.admin_overview() returns jsonb
language plpgsql stable security definer set search_path = public, pg_temp as $$
declare r text := public.portal_need(array['founder','ceo','cmo']); money boolean := r in ('founder','ceo'); out jsonb;
begin
  out := jsonb_build_object(
    'role', r,
    'shops', (select count(*) from public.companies),
    'new_7d', (select count(*) from public.companies where created_at > now() - interval '7 days'),
    'new_30d', (select count(*) from public.companies where created_at > now() - interval '30 days'),
    'by_status', coalesce((select jsonb_object_agg(st, n) from (
        select case when s.company_id is null then 'none'
                    when s.status in ('trial','active') and s.current_period_end <= now() then 'expired'
                    else s.status end st, count(*) n
        from public.companies c left join public.subscriptions s on s.company_id = c.id group by 1) x), '{}'::jsonb),
    'by_plan', coalesce((select jsonb_object_agg(coalesce(plan_code, 'none'), n) from (
        select s.plan_code, count(*) n from public.companies c left join public.subscriptions s on s.company_id = c.id group by 1) x), '{}'::jsonb),
    'by_country', coalesce((select jsonb_object_agg(coalesce(country_code, '?'), n) from (
        select country_code, count(*) n from public.companies group by 1) x), '{}'::jsonb),
    'trials_ending_48h', (select count(*) from public.subscriptions where status = 'trial'
        and current_period_end between now() and now() + interval '48 hours'),
    'signups_30d', coalesce((select jsonb_agg(jsonb_build_object('day', d::date, 'n',
        (select count(*) from public.companies c where c.created_at >= d and c.created_at < d + interval '1 day')) order by d)
        from generate_series(date_trunc('day', now()) - interval '29 days', date_trunc('day', now()), interval '1 day') d), '[]'::jsonb),
    'paying_shops', (select count(*) from public.subscriptions where status = 'active' and current_period_end > now())
  );
  if money then
    out := out || jsonb_build_object(
      'plan_revenue', coalesce((select jsonb_agg(jsonb_build_object('currency', currency_code, 'all', a, 'd30', b, 'month', m)) from (
          select currency_code, sum(amount_minor) a,
                 sum(amount_minor) filter (where paid_at > now() - interval '30 days') b,
                 sum(amount_minor) filter (where paid_at >= date_trunc('month', now())) m
          from public.subscription_payments group by currency_code) x), '[]'::jsonb),
      'online_payments_30d', coalesce((select jsonb_agg(jsonb_build_object('currency', currency, 'count', n, 'amount', a)) from (
          select currency, count(*) n, sum(amount_paise) a from public.online_payments
          where status = 'paid' and paid_at > now() - interval '30 days' group by currency) x), '[]'::jsonb));
  end if;
  return out;
end $$;

-- ---------------------------------------------------------------- shops (replaces 0007's version: CMO allowed, without emails)
drop function if exists public.admin_list_shops();
create function public.admin_list_shops() returns table (
  company_id uuid, name text, country_code text, created_at timestamptz, plan_code text, status text,
  current_period_end timestamptz, outlets integer, owner_email text, staff_count bigint, bills_count bigint, last_sync timestamptz)
language plpgsql stable security definer set search_path = public, pg_temp as $$
declare r text := public.portal_need(array['founder','ceo','cmo']);
begin
  return query
  select c.id, c.name, c.country_code, c.created_at, s.plan_code, s.status, s.current_period_end, coalesce(s.outlets, 1),
    case when r = 'cmo' then null else
      (select st.email from public.staff st where st.company_id = c.id and st.role = 'owner' and st.active order by st.created_at limit 1) end,
    (select count(*) from public.staff st where st.company_id = c.id and st.active),
    (select count(*) from public.pos_records p where p.company_id = c.id and p.kind = 'order' and coalesce(p.data ->> 'invoiceNo', '') <> ''),
    (select max(p.updated_at) from public.pos_records p where p.company_id = c.id)
  from public.companies c left join public.subscriptions s on s.company_id = c.id
  order by c.created_at desc;
end $$;

-- ---------------------------------------------------------------- plan payments (money: founder, CEO)
create or replace function public.admin_plan_payments(p_limit integer default 100, p_offset integer default 0) returns table (
  paid_at timestamptz, company_id uuid, shop text, amount_minor bigint, currency_code text, payment_gateway text, gateway_payment_id text)
language plpgsql stable security definer set search_path = public, pg_temp as $$
begin
  perform public.portal_need(array['founder','ceo']);
  if p_limit is null or p_limit not between 1 and 500 or p_offset is null or p_offset < 0 then raise exception 'invalid_input: limit 1 to 500' using errcode = '22023'; end if;
  return query select sp.paid_at, sp.company_id, c.name, sp.amount_minor, sp.currency_code, sp.payment_gateway, sp.gateway_payment_id
    from public.subscription_payments sp left join public.companies c on c.id = sp.company_id
    order by sp.paid_at desc nulls last limit p_limit offset p_offset;
end $$;

-- ---------------------------------------------------------------- owners' and managers' accounts (founder, CEO)
-- Who can sign in, when they last did, and whether the account is locked. Never a password or PIN.
create or replace function public.admin_accounts(p_search text default '') returns table (
  user_id uuid, company_id uuid, shop text, person text, role text, email text, phone text,
  created_at timestamptz, last_sign_in_at timestamptz, email_confirmed boolean, locked boolean)
language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare q text := lower(btrim(coalesce(p_search, '')));
begin
  perform public.portal_need(array['founder','ceo']);
  if char_length(q) > 80 then raise exception 'invalid_input: search is too long' using errcode = '22023'; end if;
  perform public.portal_log('viewed accounts', '', case when q = '' then 'all' else 'search: ' || q end);
  return query
  select u.id, st.company_id, c.name, st.name, st.role, u.email::text, u.phone::text, u.created_at, u.last_sign_in_at,
         u.email_confirmed_at is not null, coalesce(u.banned_until > now(), false)
  from public.staff st join auth.users u on u.id = st.user_id join public.companies c on c.id = st.company_id
  where st.active and st.role in ('owner','manager')
    and (q = '' or lower(coalesce(u.email, '')) like '%' || q || '%' or lower(c.name) like '%' || q || '%' or lower(st.name) like '%' || q || '%' or coalesce(u.phone, '') like '%' || q || '%')
  order by u.last_sign_in_at desc nulls last limit 500;
end $$;

-- Lock, unlock, or sign out everywhere. Reason required; written to the portal log and the shop's audit log.
-- KIRO team accounts cannot be touched here (no one locks the founder out).
create or replace function public.admin_account_action(p_user uuid, p_action text, p_reason text) returns void
language plpgsql security definer set search_path = public, pg_temp as $$
declare who text; cid uuid;
begin
  perform public.portal_need(array['founder','ceo']);
  if p_action not in ('lock','unlock','sign_out') then raise exception 'invalid_input: action must be lock, unlock or sign_out' using errcode = '22023'; end if;
  if char_length(btrim(coalesce(p_reason, ''))) < 3 then raise exception 'invalid_input: give a reason' using errcode = '22023'; end if;
  if exists (select 1 from public.platform_admins where user_id = p_user) then raise exception 'not_allowed: KIRO team accounts are managed in Team' using errcode = '42501'; end if;
  select coalesce(u.email::text, u.phone::text, u.id::text) into who from auth.users u where u.id = p_user;
  if who is null then raise exception 'not_found: no such account' using errcode = 'P0002'; end if;
  select st.company_id into cid from public.staff st where st.user_id = p_user and st.active order by st.created_at limit 1;
  if p_action = 'lock' then
    update auth.users set banned_until = now() + interval '100 years' where id = p_user;
    delete from auth.sessions where user_id = p_user;
  elsif p_action = 'unlock' then
    update auth.users set banned_until = null where id = p_user;
  else
    delete from auth.sessions where user_id = p_user;
  end if;
  perform public.portal_log('account ' || p_action, who, btrim(p_reason));
  if cid is not null then
    insert into public.audit_log (company_id, actor_user_id, action, detail)
    values (cid, auth.uid(), 'KIRO ' || case p_action when 'lock' then 'locked' when 'unlock' then 'unlocked' else 'signed out' end || ' an account',
            who || '. Reason: ' || left(btrim(p_reason), 200));
  end if;
end $$;

-- Before the portal asks Supabase Auth to email a password-reset link, it records who asked and for whom.
-- Returns the email to send to (the reset link itself comes from Supabase Auth; nobody sees the new password).
create or replace function public.admin_password_reset(p_user uuid, p_reason text) returns text
language plpgsql security definer set search_path = public, pg_temp as $$
declare m text;
begin
  perform public.portal_need(array['founder','ceo']);
  if char_length(btrim(coalesce(p_reason, ''))) < 3 then raise exception 'invalid_input: give a reason' using errcode = '22023'; end if;
  if exists (select 1 from public.platform_admins where user_id = p_user) then raise exception 'not_allowed: KIRO team accounts are managed in Team' using errcode = '42501'; end if;
  select email into m from auth.users where id = p_user;
  if m is null then raise exception 'not_found: this account has no email' using errcode = 'P0002'; end if;
  perform public.portal_log('password reset email', m, btrim(p_reason));
  return m;
end $$;

-- ---------------------------------------------------------------- the team (founder only)
create or replace function public.admin_team() returns table (user_id uuid, email text, name text, role text, added_at timestamptz, last_sign_in_at timestamptz)
language plpgsql stable security definer set search_path = public, pg_temp as $$
begin
  perform public.portal_need(array['founder']);
  return query select pa.user_id, u.email::text, pa.name, pa.role, pa.added_at, u.last_sign_in_at
    from public.platform_admins pa join auth.users u on u.id = pa.user_id order by pa.added_at;
end $$;

-- Add someone (who already has a KIRO login) to the portal, or change their role.
create or replace function public.admin_set_team(p_email text, p_role text, p_name text) returns void
language plpgsql security definer set search_path = public, pg_temp as $$
declare uid uuid; old text;
begin
  perform public.portal_need(array['founder']);
  if p_role not in ('founder','ceo','cmo') then raise exception 'invalid_input: role must be founder, ceo or cmo' using errcode = '22023'; end if;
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

create or replace function public.admin_remove_team(p_user uuid) returns void
language plpgsql security definer set search_path = public, pg_temp as $$
declare old text; m text;
begin
  perform public.portal_need(array['founder']);
  if p_user = auth.uid() then raise exception 'not_allowed: you cannot remove yourself' using errcode = '42501'; end if;
  select pa.role, u.email into old, m from public.platform_admins pa join auth.users u on u.id = pa.user_id where pa.user_id = p_user;
  if old is null then raise exception 'not_found: not in the team' using errcode = 'P0002'; end if;
  if old = 'founder' and (select count(*) from public.platform_admins where role = 'founder') = 1 then raise exception 'not_allowed: KIRO must keep at least one founder' using errcode = '42501'; end if;
  delete from public.platform_admins where user_id = p_user;
  delete from auth.sessions where user_id = p_user;
  perform public.portal_log('team removed', coalesce(m, p_user::text), old);
end $$;

-- The portal's own log (founder only): every account view, lock, reset, plan change and team change.
create or replace function public.admin_portal_log(p_limit integer default 200) returns table (at timestamptz, who text, actor_role text, action text, target text, detail text)
language plpgsql stable security definer set search_path = public, pg_temp as $$
begin
  perform public.portal_need(array['founder']);
  if p_limit is null or p_limit not between 1 and 1000 then raise exception 'invalid_input: limit 1 to 1000' using errcode = '22023'; end if;
  return query select a.at, coalesce(u.email::text, a.actor::text), a.actor_role, a.action, a.target, a.detail
    from public.platform_admin_audit a left join auth.users u on u.id = a.actor order by a.at desc limit p_limit;
end $$;

-- 0007's plan change: founder and CEO only now (not the CMO), and also written to the portal log.
create or replace function public.admin_set_plan_logged(p_company uuid, p_plan_code text, p_status text, p_period_end timestamptz,
                                                        p_outlets integer, p_reason text) returns void
language plpgsql security definer set search_path = public, pg_temp as $$
begin
  perform public.portal_need(array['founder','ceo']);
  perform public.admin_set_plan(p_company, p_plan_code, p_status, p_period_end, p_outlets, p_reason);
  perform public.portal_log('plan changed', (select name from public.companies where id = p_company),
    p_plan_code || ' ' || p_status || ' to ' || to_char(p_period_end, 'YYYY-MM-DD') || '. Reason: ' || btrim(p_reason));
end $$;

-- ---------------------------------------------------------------- execute rights: signed-in users only (each function checks the role)
revoke all on function public.platform_role(), public.admin_me(), public.admin_overview(), public.admin_list_shops(),
  public.admin_plan_payments(integer, integer), public.admin_accounts(text), public.admin_account_action(uuid, text, text),
  public.admin_password_reset(uuid, text), public.admin_team(), public.admin_set_team(text, text, text), public.admin_remove_team(uuid),
  public.admin_portal_log(integer), public.admin_set_plan_logged(uuid, text, text, timestamptz, integer, text) from public, anon;
grant execute on function public.platform_role(), public.admin_me(), public.admin_overview(), public.admin_list_shops(),
  public.admin_plan_payments(integer, integer), public.admin_accounts(text), public.admin_account_action(uuid, text, text),
  public.admin_password_reset(uuid, text), public.admin_team(), public.admin_set_team(text, text, text), public.admin_remove_team(uuid),
  public.admin_portal_log(integer), public.admin_set_plan_logged(uuid, text, text, timestamptz, integer, text) to authenticated;

-- ---------------------------------------------------------------- subscriptions, by hand (owner decision 17 Dec 2026, 10:30)
-- KIRO switches plans on and off itself from the portal: payment received → "Mark paid" adds one year from the later
-- of today or the current end date and records the payment (amount, currency, reference); "Stop" ends it now;
-- "Resume" switches a stopped or paused plan back on while its paid time has not run out. Founder and CEO.
create or replace function public.admin_subscription_action(p_company uuid, p_action text, p_reason text,
    p_amount_minor bigint default null, p_currency text default null, p_reference text default null) returns jsonb
language plpgsql security definer set search_path = public, pg_temp as $$
declare s public.subscriptions; shop text; new_end timestamptz; cur text := upper(btrim(coalesce(p_currency, '')));
begin
  perform public.portal_need(array['founder','ceo']);
  if p_action not in ('mark_paid','stop','resume') then raise exception 'invalid_input: action must be mark_paid, stop or resume' using errcode = '22023'; end if;
  if char_length(btrim(coalesce(p_reason, ''))) < 3 then raise exception 'invalid_input: give a reason' using errcode = '22023'; end if;
  select name into shop from public.companies where id = p_company;
  if shop is null then raise exception 'not_found: no such shop' using errcode = 'P0002'; end if;
  select * into s from public.subscriptions where company_id = p_company for update;
  if p_action = 'mark_paid' then
    if p_amount_minor is null or p_amount_minor <= 0 or p_amount_minor > 100000000000 then raise exception 'invalid_input: type the amount received' using errcode = '22023'; end if;
    if cur !~ '^[A-Z]{3}$' then raise exception 'invalid_input: currency like INR, AED, GBP' using errcode = '22023'; end if;
    if char_length(btrim(coalesce(p_reference, ''))) not between 3 and 80 then raise exception 'invalid_input: type the payment reference (UPI ref, bank ref or receipt no.)' using errcode = '22023'; end if;
    if exists (select 1 from public.subscription_payments where payment_gateway = 'manual' and gateway_payment_id = btrim(p_reference)) then
      raise exception 'invalid_input: this payment reference is already recorded' using errcode = '23505';
    end if;
    new_end := greatest(now(), coalesce(s.current_period_end, now())) + interval '1 year';
    insert into public.subscription_payments (company_id, payment_gateway, gateway_payment_id, amount_minor, currency_code, paid_at)
    values (p_company, 'manual', btrim(p_reference), p_amount_minor, cur, now());
    if s.company_id is null then
      insert into public.subscriptions (company_id, plan_code, status, current_period_end, outlets, status_changed_at)
      values (p_company, 'pro', 'active', new_end, 1, now());
    else
      update public.subscriptions set status = 'active', current_period_end = new_end,
        status_changed_at = case when status <> 'active' then now() else status_changed_at end, updated_at = now()
      where company_id = p_company;
    end if;
  elsif p_action = 'stop' then
    if s.company_id is null then raise exception 'not_found: this shop has no plan' using errcode = 'P0002'; end if;
    new_end := now();
    update public.subscriptions set status = 'expired', current_period_end = now(), status_changed_at = now(), updated_at = now() where company_id = p_company;
  else
    if s.company_id is null or s.status not in ('paused','expired','cancelled') then raise exception 'invalid_input: only a stopped or paused plan can be resumed' using errcode = '22023'; end if;
    if s.current_period_end <= now() then raise exception 'invalid_input: the paid time has run out; use Mark paid' using errcode = '22023'; end if;
    new_end := s.current_period_end;
    update public.subscriptions set status = 'active', status_changed_at = now(), updated_at = now() where company_id = p_company;
  end if;
  insert into public.audit_log (company_id, actor_user_id, action, detail)
  values (p_company, auth.uid(), 'KIRO ' || case p_action when 'mark_paid' then 'recorded a payment' when 'stop' then 'stopped the plan' else 'resumed the plan' end,
    case when p_action = 'mark_paid' then cur || ' ' || (p_amount_minor / 100.0)::text || ', ref ' || btrim(p_reference) || '. ' else '' end ||
    'Valid till ' || to_char(new_end, 'YYYY-MM-DD') || '. Reason: ' || left(btrim(p_reason), 200));
  perform public.portal_log(case p_action when 'mark_paid' then 'payment recorded' when 'stop' then 'plan stopped' else 'plan resumed' end, shop,
    case when p_action = 'mark_paid' then cur || ' ' || p_amount_minor || ' (minor units), ref ' || btrim(p_reference) || '. ' else '' end ||
    'Till ' || to_char(new_end, 'YYYY-MM-DD') || '. Reason: ' || btrim(p_reason));
  return jsonb_build_object('status', (select status from public.subscriptions where company_id = p_company), 'current_period_end', new_end);
end $$;
revoke all on function public.admin_subscription_action(uuid, text, text, bigint, text, text) from public, anon;
grant execute on function public.admin_subscription_action(uuid, text, text, bigint, text, text) to authenticated;

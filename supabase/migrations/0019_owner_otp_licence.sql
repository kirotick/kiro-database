-- 0019_owner_otp_licence.sql  (KIRO, 25 Dec 2026)
-- Owner decisions 25 Dec 2026:
--   * The shop OWNER logs in with their own mobile number or email + OTP (Supabase Auth) before they pay for a plan.
--     Cashiers, waiters and other devices keep the one-time QR and the counter PIN.
--   * For a 3-day trial, KIRO gives the owner the shop's licence number (0018). After the OTP login the owner types it,
--     and the shop becomes theirs. The 3 days start at that moment, not when KIRO created the shop.
-- Safety:
--   * Only a real OTP login (not an anonymous QR device) can claim, and only for the mobile or email that KIRO typed
--     for the owner when it created the shop. A leaked licence number alone is not enough.
--   * One claim per shop. A shop already claimed by another real login is refused.
--   * An owner who first joined by QR (anonymous device) can move to their OTP login with the licence; the trial
--     clock is not reset then.
--   * 10 wrong tries per login in 1 hour stop further tries for an hour. Wrong tries answer {"ok": false} instead of
--     raising an error, so the try is really saved (an error would undo it).
--   * KIRO team logins (founder, CEO, CMO) cannot own a shop.
-- Needs 0014 (KIRO creates shops) and 0018 (licence numbers). Safe to run twice.

alter table public.companies add column if not exists activated_at timestamptz;

create table if not exists public.licence_claim_failures (
  id bigint generated always as identity primary key,
  user_id uuid not null,
  at timestamptz not null default now()
);
create index if not exists licence_claim_failures_user on public.licence_claim_failures (user_id, at);
alter table public.licence_claim_failures enable row level security;  -- no policies: nobody reads it through the API
revoke all on table public.licence_claim_failures from public, anon, authenticated;

create or replace function public.claim_licence(p_licence text) returns jsonb
language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare
  v_uid uuid := auth.uid(); u auth.users; v_lic text; c public.companies; s public.staff; v_phone text; v_email text;
  v_prev_anon boolean := false; n int; v_end timestamptz; sub public.subscriptions;
begin
  if v_uid is null then raise exception 'not_signed_in' using errcode = '28000'; end if;
  select * into u from auth.users where id = v_uid;
  if not found then raise exception 'not_signed_in' using errcode = '28000'; end if;
  if coalesce(u.is_anonymous, false) or coalesce((auth.jwt() ->> 'is_anonymous')::boolean, false) then
    return jsonb_build_object('ok', false, 'error', 'need_otp: log in with your mobile number or email first');
  end if;
  v_phone := right(regexp_replace(coalesce(u.phone, ''), '\D', '', 'g'), 10);
  v_email := lower(btrim(coalesce(u.email, '')));
  if (u.phone_confirmed_at is null or v_phone = '') and (u.email_confirmed_at is null or v_email = '') then
    return jsonb_build_object('ok', false, 'error', 'need_otp: log in with your mobile number or email first');
  end if;
  if exists (select 1 from public.platform_admins where user_id = v_uid) then
    return jsonb_build_object('ok', false, 'error', 'not_allowed: a KIRO team login cannot own a shop. Use another mobile or email');
  end if;

  select count(*) into n from public.licence_claim_failures where user_id = v_uid and at > now() - interval '1 hour';
  if n >= 10 then return jsonb_build_object('ok', false, 'error', 'too_many_tries: wait one hour, then try again or call KIRO'); end if;

  -- Accept it typed with or without dashes or spaces, in any case.
  v_lic := upper(regexp_replace(coalesce(p_licence, ''), '[^A-Za-z0-9]', '', 'g'));
  if v_lic !~ '^[2-9A-HJ-NP-Z]{16}$' then
    insert into public.licence_claim_failures (user_id) values (v_uid);
    return jsonb_build_object('ok', false, 'error', 'bad_licence: a licence number has 16 letters and numbers, like K7QX-M2PA-9RTD-4WZB');
  end if;
  v_lic := substr(v_lic, 1, 4) || '-' || substr(v_lic, 5, 4) || '-' || substr(v_lic, 9, 4) || '-' || substr(v_lic, 13, 4);

  select * into c from public.companies where licence_no = v_lic for update;
  if not found then
    insert into public.licence_claim_failures (user_id) values (v_uid);
    return jsonb_build_object('ok', false, 'error', 'bad_licence: this licence number was not found. Check it with KIRO');
  end if;
  select * into s from public.staff where company_id = c.id and role = 'owner' and active order by created_at limit 1 for update;
  if not found then
    insert into public.licence_claim_failures (user_id) values (v_uid);
    return jsonb_build_object('ok', false, 'error', 'bad_licence: this shop has no owner yet. Call KIRO');
  end if;

  -- Already theirs (second phone, or typed twice): just open it.
  if s.user_id = v_uid then
    return jsonb_build_object('ok', true, 'company_id', c.id, 'shop_no', c.shop_no, 'staff_id', s.id, 'name', s.name, 'role', s.role, 'again', true);
  end if;

  -- The mobile or email KIRO typed for the owner must be the one they logged in with.
  if not ((s.mobile is not null and v_phone <> '' and u.phone_confirmed_at is not null and s.mobile = v_phone)
       or (s.email is not null and v_email <> '' and u.email_confirmed_at is not null and lower(s.email) = v_email)) then
    insert into public.licence_claim_failures (user_id) values (v_uid);
    return jsonb_build_object('ok', false, 'error', 'wrong_login: this licence is for another mobile number or email. Log in with the one you gave KIRO');
  end if;

  if s.user_id is not null then
    select coalesce(x.is_anonymous, false) into v_prev_anon from auth.users x where x.id = s.user_id;
    if not coalesce(v_prev_anon, false) then
      insert into public.licence_claim_failures (user_id) values (v_uid);
      return jsonb_build_object('ok', false, 'error', 'already_claimed: this shop is already activated by another login. Call KIRO');
    end if;
  end if;
  if exists (select 1 from public.staff where user_id = v_uid and active) then
    return jsonb_build_object('ok', false, 'error', 'already_linked: this login already belongs to another shop. Call KIRO');
  end if;

  update public.staff set user_id = v_uid where id = s.id;

  -- First activation of a trial shop: the 3 days start now.
  if c.activated_at is null then
    select * into sub from public.subscriptions where company_id = c.id for update;
    if found and sub.status = 'trial' and s.user_id is null then
      v_end := now() + interval '3 days';
      update public.subscriptions set current_period_end = v_end, trial_ends_at = v_end where company_id = c.id;
    end if;
    update public.companies set activated_at = now() where id = c.id;
  end if;
  delete from public.licence_claim_failures where user_id = v_uid;
  return jsonb_build_object('ok', true, 'company_id', c.id, 'shop_no', c.shop_no, 'staff_id', s.id, 'name', s.name, 'role', s.role,
    'moved_from_qr', coalesce(v_prev_anon, false));
end $$;
revoke all on function public.claim_licence(text) from public, anon;
grant execute on function public.claim_licence(text) to authenticated;

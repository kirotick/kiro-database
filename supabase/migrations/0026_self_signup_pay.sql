-- 0026: Create new account, see the plan, pay, then use (owner decisions 28 Dec 2026).
--   * A new owner makes an account (email + password, email confirmed with the 8-digit code), then their shop here.
--     The shop starts as 'incomplete': company_active() is false, so nothing works until KIRO is paid.
--   * One plan: Rs 14,999 a year for each outlet + 18% GST = Rs 17,698.82 (1769882 paise). Worked out in ONE place,
--     kiro_plan_quote(). Paid with a Razorpay payment link on KIRO's own Razorpay account (Edge Function "account").
--     A payment counts only when Razorpay itself says the link is paid with exactly that amount (checked on the server).
--   * Owners can also sign in with their mobile number and password: the server finds the account by the number, so
--     the screen never tells anyone which email belongs to which number. 5 wrong tries lock that number for 15 minutes.
-- Safe to run twice.

-- ---------------------------------------------------------------- 1. the price (one place)
create or replace function public.kiro_plan_quote() returns jsonb
language sql immutable set search_path = public, pg_temp as $$
  -- base and GST in paise; GST rounded to the nearest paisa (18% of 1499900 = 269982 exactly)
  select jsonb_build_object('plan', 'KIRO yearly, 1 outlet', 'base_paise', 1499900, 'gst_bp', 1800,
    'gst_paise', round(1499900::bigint * 1800 / 10000.0)::bigint, 'total_paise', 1499900 + round(1499900::bigint * 1800 / 10000.0)::bigint,
    'months', 12, 'currency', 'INR')
$$;
grant execute on function public.kiro_plan_quote() to anon, authenticated, service_role;

-- ---------------------------------------------------------------- 2. payments to KIRO
create table if not exists public.kiro_payments (
  id uuid primary key default gen_random_uuid(),
  company_id uuid not null references public.companies(id) on delete cascade,
  user_id uuid not null,
  base_paise bigint not null check (base_paise > 0),
  gst_paise bigint not null check (gst_paise >= 0),
  amount_paise bigint not null check (amount_paise = base_paise + gst_paise),
  status text not null default 'created' check (status in ('created','paid','failed','expired')),
  link_id text unique, short_url text, payment_id text unique, method text,
  period_start timestamptz, period_end timestamptz,
  created_at timestamptz not null default now(), paid_at timestamptz, note text);
create index if not exists kiro_payments_company on public.kiro_payments (company_id, created_at desc);
alter table public.kiro_payments enable row level security;
drop policy if exists kiro_payments_owner_read on public.kiro_payments;
create policy kiro_payments_owner_read on public.kiro_payments for select to authenticated
  using (public.my_role_in(company_id) = 'owner' or public.is_platform_admin());
revoke insert, update, delete on public.kiro_payments from anon, authenticated;
grant select on public.kiro_payments to authenticated;

-- ---------------------------------------------------------------- 3. the new owner makes their shop
create or replace function public.signup_create_shop(p jsonb) returns jsonb
language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare
  d public.country_defaults; cid uuid; sid uuid; v_no text; v_uid uuid := auth.uid(); v_email text; v_ok timestamptz;
  v_name text := btrim(coalesce(p->>'shop_name', '')); v_owner text := btrim(coalesce(p->>'owner_name', ''));
  v_mobile text := right(regexp_replace(coalesce(p->>'mobile', ''), '[^0-9]', '', 'g'), 10);
  v_type text := coalesce(nullif(p->>'outlet_type', ''), 'restaurant');
begin
  if v_uid is null then raise exception 'not_signed_in' using errcode = '28000'; end if;
  select lower(email), email_confirmed_at into v_email, v_ok from auth.users where id = v_uid;
  if v_email is null or v_ok is null then raise exception 'invalid_input: confirm your email first' using errcode = '22023'; end if;
  if v_email like '%@staff.kirobill.com' or v_email like '%@team.kirobill.com' or v_email like '%@demo.kirobill.com' then
    raise exception 'not_allowed' using errcode = '42501'; end if;
  -- One account, one shop. A second call returns the shop already made (safe to retry after a cut connection).
  select s.company_id, c.shop_no into cid, v_no from public.staff s join public.companies c on c.id = s.company_id
   where s.user_id = v_uid limit 1;
  if cid is not null then return jsonb_build_object('company_id', cid, 'shop_no', v_no, 'existing', true); end if;
  if char_length(v_name) not between 1 and 80 then raise exception 'invalid_input: shop name must be 1 to 80 characters' using errcode = '22023'; end if;
  if char_length(v_owner) not between 1 and 40 then raise exception 'invalid_input: your name must be 1 to 40 characters' using errcode = '22023'; end if;
  if v_mobile !~ '^[6-9][0-9]{9}$' then raise exception 'invalid_input: mobile must be a 10-digit Indian number' using errcode = '22023'; end if;
  if v_type not in ('restaurant','cafe','food_truck','cloud_kitchen','bar','bakery','qsr','other') then
    raise exception 'invalid_input: choose a type of business' using errcode = '22023'; end if;
  if exists (select 1 from public.staff where lower(email) = v_email) then
    raise exception 'invalid_input: this email is already in a KIRO shop. Log in instead' using errcode = '22023'; end if;
  if exists (select 1 from public.staff where mobile = v_mobile and user_id is not null and active) then
    raise exception 'invalid_input: this mobile number is already used by a KIRO login' using errcode = '22023'; end if;
  select * into d from public.country_defaults where country_code = 'IN';
  if not found then raise exception 'invalid_country' using errcode = '22023'; end if;
  insert into public.companies (name, country_code, outlet_type, currency_code, currency_minor_unit, currency_symbol, locale, timezone,
    date_format, tax_system, tax_label, prices_include_tax, receipt_title)
  values (v_name, d.country_code, v_type, d.currency_code, d.currency_minor_unit, d.currency_symbol, d.locale,
    d.default_timezone, d.date_format, d.tax_system, d.tax_label, d.prices_include_tax, d.receipt_title)
  returning id, shop_no into cid, v_no;
  insert into public.tax_rates (company_id, name, rate_bp, components, is_default)
  values (cid, 'Standard rate', public.taxes_total_bp(d.default_taxes), d.default_taxes, true);
  -- Not usable until paid: 'incomplete' and a period that has already ended.
  insert into public.subscriptions (company_id, plan_code, status, current_period_end)
  values (cid, 'pro', 'incomplete', now());
  insert into public.staff (company_id, user_id, mobile, email, name, role) values (cid, v_uid, v_mobile, v_email, v_owner, 'owner') returning id into sid;
  insert into public.audit_log (company_id, actor_user_id, action, detail)
  values (cid, v_uid, 'Shop created by owner sign-up', v_name || ', waiting for payment');
  return jsonb_build_object('company_id', cid, 'shop_no', v_no, 'owner_staff_id', sid, 'existing', false);
end $$;
revoke all on function public.signup_create_shop(jsonb) from public, anon;
grant execute on function public.signup_create_shop(jsonb) to authenticated;

-- Where the signed-in person stands: no shop yet, waiting for payment, or paid.
create or replace function public.signup_status() returns jsonb
language sql stable security definer set search_path = public, pg_temp as $$
  select coalesce((
    select jsonb_build_object('company_id', c.id, 'shop_no', c.shop_no, 'shop_name', c.name, 'role', s.role,
      'status', sb.status, 'period_end', sb.current_period_end, 'active', public.company_active(c.id),
      'quote', public.kiro_plan_quote())
      from public.staff s join public.companies c on c.id = s.company_id left join public.subscriptions sb on sb.company_id = c.id
     where s.user_id = auth.uid() and s.active order by s.created_at limit 1),
    jsonb_build_object('company_id', null, 'quote', public.kiro_plan_quote()))
$$;
revoke all on function public.signup_status() from public, anon;
grant execute on function public.signup_status() to authenticated;

-- ---------------------------------------------------------------- 4. paying (server only: Edge Function "account")
-- Starts a payment for the owner's shop, or hands back the one started in the last 25 minutes.
create or replace function public.kiro_pay_begin(p_user uuid) returns jsonb
language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare s record; q jsonb := public.kiro_plan_quote(); r public.kiro_payments; v_email text;
begin
  select st.company_id, st.name, st.mobile, c.name as shop, c.shop_no into s from public.staff st join public.companies c on c.id = st.company_id
   where st.user_id = p_user and st.active and st.role = 'owner' order by st.created_at limit 1;
  if not found then raise exception 'not_allowed: only the shop owner can pay' using errcode = '42501'; end if;
  if exists (select 1 from public.subscriptions where company_id = s.company_id and status = 'active' and current_period_end > now() + interval '30 days') then
    raise exception 'invalid_input: this shop is already paid' using errcode = '22023'; end if;
  select lower(email) into v_email from auth.users where id = p_user;
  select * into r from public.kiro_payments where company_id = s.company_id and status = 'created' and short_url is not null
     and created_at > now() - interval '25 minutes' order by created_at desc limit 1;
  if found then return jsonb_build_object('id', r.id, 'amount_paise', r.amount_paise, 'short_url', r.short_url, 'link_id', r.link_id, 'reused', true); end if;
  update public.kiro_payments set status = 'expired' where company_id = s.company_id and status = 'created';
  insert into public.kiro_payments (company_id, user_id, base_paise, gst_paise, amount_paise)
  values (s.company_id, p_user, (q->>'base_paise')::bigint, (q->>'gst_paise')::bigint, (q->>'total_paise')::bigint) returning * into r;
  return jsonb_build_object('id', r.id, 'amount_paise', r.amount_paise, 'base_paise', r.base_paise, 'gst_paise', r.gst_paise,
    'company_id', s.company_id, 'shop_no', s.shop_no, 'shop', s.shop, 'name', s.name, 'mobile', s.mobile, 'email', v_email, 'reused', false);
end $$;
revoke all on function public.kiro_pay_begin(uuid) from public, anon, authenticated;

create or replace function public.kiro_pay_set_link(p_id uuid, p_link text, p_url text) returns void
language sql volatile security definer set search_path = public, pg_temp as $$
  update public.kiro_payments set link_id = p_link, short_url = p_url where id = p_id and status = 'created' and link_id is null
$$;
revoke all on function public.kiro_pay_set_link(uuid, text, text) from public, anon, authenticated;

create or replace function public.kiro_pay_failed(p_id uuid, p_note text) returns void
language sql volatile security definer set search_path = public, pg_temp as $$
  update public.kiro_payments set status = 'failed', note = left(p_note, 300) where id = p_id and status = 'created'
$$;
revoke all on function public.kiro_pay_failed(uuid, text) from public, anon, authenticated;

-- The payment for this user's shop to check (latest), for the "I have paid" button.
create or replace function public.kiro_pay_latest(p_user uuid) returns jsonb
language sql stable security definer set search_path = public, pg_temp as $$
  select to_jsonb(k) - 'note' from public.kiro_payments k
   where k.company_id = (select company_id from public.staff where user_id = p_user and active and role = 'owner' order by created_at limit 1)
   order by k.created_at desc limit 1
$$;
revoke all on function public.kiro_pay_latest(uuid) from public, anon, authenticated;

create or replace function public.kiro_pay_by_link(p_link text) returns jsonb
language sql stable security definer set search_path = public, pg_temp as $$
  select to_jsonb(k) - 'note' from public.kiro_payments k where k.link_id = p_link
$$;
revoke all on function public.kiro_pay_by_link(text) from public, anon, authenticated;

-- Razorpay said (checked by the server) that this link was paid. Exactly the amount, once. The shop gets 1 year from
-- today, or from the end of time already paid for.
create or replace function public.kiro_pay_mark_paid(p_id uuid, p_payment text, p_amount bigint, p_method text) returns jsonb
language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare r public.kiro_payments; v_start timestamptz; v_end timestamptz;
begin
  select * into r from public.kiro_payments where id = p_id for update;
  if not found then raise exception 'not_found' using errcode = 'P0002'; end if;
  if r.status = 'paid' then return jsonb_build_object('ok', true, 'already', true, 'period_end', r.period_end); end if;
  if p_amount is distinct from r.amount_paise then
    -- Saved as failed (not raised, so the record stays): KIRO never opens a shop for a different amount.
    update public.kiro_payments set status = 'failed', note = 'Amount from Razorpay ' || coalesce(p_amount::text, 'none') || ' is not ' || r.amount_paise where id = p_id;
    insert into public.audit_log (company_id, actor_user_id, action, detail)
    values (r.company_id, r.user_id, 'KIRO payment amount wrong', 'Razorpay ' || coalesce(p_payment, '?') || ' shows ' || coalesce(p_amount::text, 'none') || ' paise, expected ' || r.amount_paise);
    return jsonb_build_object('ok', false, 'reason', 'amount_mismatch');
  end if;
  if coalesce(p_payment, '') !~ '^pay_[A-Za-z0-9]{6,40}$' then raise exception 'invalid_input: payment id' using errcode = '22023'; end if;
  select greatest(now(), case when status = 'active' then current_period_end else now() end) into v_start
    from public.subscriptions where company_id = r.company_id for update;
  v_start := coalesce(v_start, now()); v_end := v_start + interval '1 year';
  update public.kiro_payments set status = 'paid', payment_id = p_payment, method = left(coalesce(p_method, ''), 20), paid_at = now(),
    period_start = v_start, period_end = v_end where id = p_id;
  insert into public.subscriptions (company_id, plan_code, status, current_period_end)
  values (r.company_id, 'pro', 'active', v_end)
  on conflict (company_id) do update set status = 'active', current_period_end = v_end, trial_ends_at = null, status_changed_at = now(), updated_at = now();
  insert into public.subscription_payments (company_id, payment_gateway, gateway_payment_id, amount_minor, currency_code, paid_at)
  values (r.company_id, 'razorpay', p_payment, r.amount_paise, 'INR', now());
  insert into public.audit_log (company_id, actor_user_id, action, detail)
  values (r.company_id, r.user_id, 'KIRO plan paid', 'Rs ' || to_char(r.amount_paise / 100.0, 'FM9999990.00') || ' (incl. GST), Razorpay ' || p_payment || ', until ' || to_char(v_end, 'DD Mon YYYY'));
  return jsonb_build_object('ok', true, 'already', false, 'period_end', v_end);
end $$;
revoke all on function public.kiro_pay_mark_paid(uuid, text, bigint, text) from public, anon, authenticated;

-- ---------------------------------------------------------------- 5. sign in with mobile number + password (server only)
create table if not exists public.mobile_login_failures (mobile text not null, at timestamptz not null default now());
create index if not exists mobile_login_failures_m on public.mobile_login_failures (mobile, at desc);
alter table public.mobile_login_failures enable row level security;   -- no policies: server only
revoke all on public.mobile_login_failures from anon, authenticated;

-- The sign-in email for this number, or a reason. Same answer ('wrong') for an unknown number and a number shared by
-- two logins, so the screen never confirms who has which number.
create or replace function public.mobile_login_lookup(p_mobile text) returns jsonb
language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare m text := right(regexp_replace(coalesce(p_mobile, ''), '[^0-9]', '', 'g'), 10); n int; v_email text; v_last timestamptz;
begin
  if m !~ '^[6-9][0-9]{9}$' then return jsonb_build_object('ok', false, 'reason', 'bad'); end if;
  delete from public.mobile_login_failures where at < now() - interval '1 day';
  select count(*), max(at) into n, v_last from public.mobile_login_failures where mobile = m and at > now() - interval '15 minutes';
  if n >= 5 then return jsonb_build_object('ok', false, 'reason', 'locked', 'locked_until', v_last + interval '15 minutes'); end if;
  select min(lower(u.email)) into v_email from public.staff s join auth.users u on u.id = s.user_id
   where s.mobile = m and s.active and u.email not like '%@staff.kirobill.com'
   having count(distinct s.user_id) = 1;
  if v_email is null then
    insert into public.mobile_login_failures (mobile) values (m);
    return jsonb_build_object('ok', false, 'reason', 'wrong', 'tries_left', greatest(0, 4 - n));
  end if;
  return jsonb_build_object('ok', true, 'email', v_email, 'tries_left', 5 - n);
end $$;
revoke all on function public.mobile_login_lookup(text) from public, anon, authenticated;

create or replace function public.mobile_login_result(p_mobile text, p_ok boolean) returns void
language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare m text := right(regexp_replace(coalesce(p_mobile, ''), '[^0-9]', '', 'g'), 10);
begin
  if p_ok then delete from public.mobile_login_failures where mobile = m;
  else insert into public.mobile_login_failures (mobile) values (m); end if;
end $$;
revoke all on function public.mobile_login_result(text, boolean) from public, anon, authenticated;

do $$ begin
  grant execute on function public.kiro_pay_begin(uuid), public.kiro_pay_set_link(uuid, text, text), public.kiro_pay_failed(uuid, text),
    public.kiro_pay_latest(uuid), public.kiro_pay_by_link(text), public.kiro_pay_mark_paid(uuid, text, bigint, text),
    public.mobile_login_lookup(text), public.mobile_login_result(text, boolean) to service_role;
  grant select, insert, update, delete on public.kiro_payments, public.mobile_login_failures to service_role;
end $$;

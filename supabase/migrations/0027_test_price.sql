-- 0027: a short-lived test price for one shop (owner decision 29 Dec 2026: test the live Razorpay flow with Rs 1).
--   * kiro_test_prices: one row per shop, with its own amount and an end time. Server-only (RLS on, no policies).
--   * kiro_quote_for(shop): the test price while its row is valid, else the normal kiro_plan_quote().
--     The plan screen (signup_status) and the payment (kiro_pay_begin) both use it, so what is shown is what is charged.
--   * Seeded for the owner's test shop KR-IN-00007: Rs 1.00 (85 paise + 15 paise GST) for 24 hours from running this.
--     After that it is the normal price again by itself. Every other shop never sees it.
-- Safe to run twice (the seed only refreshes the 24 hours).

create table if not exists public.kiro_test_prices (
  company_id uuid primary key references public.companies(id) on delete cascade,
  base_paise bigint not null check (base_paise > 0),
  gst_paise bigint not null check (gst_paise >= 0),
  ends_at timestamptz not null,
  note text,
  created_at timestamptz not null default now());
alter table public.kiro_test_prices enable row level security;
revoke all on public.kiro_test_prices from anon, authenticated;
grant select, insert, update, delete on public.kiro_test_prices to service_role;

create or replace function public.kiro_quote_for(p_company uuid) returns jsonb
language sql stable security definer set search_path = public, pg_temp as $$
  select coalesce(
    (select jsonb_build_object('plan', 'KIRO yearly, 1 outlet (test price)', 'base_paise', t.base_paise, 'gst_bp', 1800,
       'gst_paise', t.gst_paise, 'total_paise', t.base_paise + t.gst_paise, 'months', 12, 'currency', 'INR', 'test', true)
       from public.kiro_test_prices t where t.company_id = p_company and t.ends_at > now()),
    public.kiro_plan_quote())
$$;
revoke all on function public.kiro_quote_for(uuid) from public, anon, authenticated;
grant execute on function public.kiro_quote_for(uuid) to service_role;

create or replace function public.signup_status() returns jsonb
language sql stable security definer set search_path = public, pg_temp as $$
  select coalesce((
    select jsonb_build_object('company_id', c.id, 'shop_no', c.shop_no, 'shop_name', c.name, 'role', s.role,
      'status', sb.status, 'period_end', sb.current_period_end, 'active', public.company_active(c.id),
      'quote', public.kiro_quote_for(c.id))
      from public.staff s join public.companies c on c.id = s.company_id left join public.subscriptions sb on sb.company_id = c.id
     where s.user_id = auth.uid() and s.active order by s.created_at limit 1),
    jsonb_build_object('company_id', null, 'quote', public.kiro_plan_quote()))
$$;
revoke all on function public.signup_status() from public, anon;
grant execute on function public.signup_status() to authenticated;

create or replace function public.kiro_pay_begin(p_user uuid) returns jsonb
language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare s record; q jsonb; r public.kiro_payments; v_email text;
begin
  select st.company_id, st.name, st.mobile, c.name as shop, c.shop_no into s from public.staff st join public.companies c on c.id = st.company_id
   where st.user_id = p_user and st.active and st.role = 'owner' order by st.created_at limit 1;
  if not found then raise exception 'not_allowed: only the shop owner can pay' using errcode = '42501'; end if;
  q := public.kiro_quote_for(s.company_id);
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
grant execute on function public.kiro_pay_begin(uuid) to service_role;

-- The owner's test shop: Rs 1.00 for 24 hours (only if that shop exists here).
insert into public.kiro_test_prices (company_id, base_paise, gst_paise, ends_at, note)
select id, 85, 15, now() + interval '24 hours', 'Owner test of live Razorpay, 29 Dec 2026'
  from public.companies where shop_no = 'KR-IN-00007'
on conflict (company_id) do update set base_paise = 85, gst_paise = 15, ends_at = now() + interval '24 hours';

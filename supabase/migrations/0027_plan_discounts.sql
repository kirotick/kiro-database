-- 0027: plan discounts given by the KIRO team (owner decisions 29 Dec 2026), first used for a Rs 1 live Razorpay test.
--   * kiro_offers: at most one discount per shop: % off, Rs off, or a special plan price, with an end date and a reason.
--     Server-only table (RLS on, no policies). Set and removed by the Founder or CEO in the portal (admin_set_offer /
--     admin_clear_offer), every change written to the shop's audit log.
--   * kiro_quote_for(shop): the price for that shop, in ONE place: the plan price, less the discount while it is valid,
--     then 18% GST on what is left. The plan screen (signup_status) and the payment (kiro_pay_begin) both use it, so what
--     is shown is what is charged. A discount never takes the total below Rs 1 (Razorpay's minimum).
--   * Seeded: the owner's test shop KR-IN-00007 gets a special price of 85 paise + 15 paise GST = Rs 1.00 for 24 hours.
-- Safe to run twice.

create table if not exists public.kiro_offers (
  company_id uuid primary key references public.companies(id) on delete cascade,
  kind text not null check (kind in ('percent', 'amount_off', 'price')),
  value bigint not null check (value > 0),          -- percent: 1-99; amount_off and price: paise, before GST
  ends_at timestamptz not null,
  reason text not null check (char_length(reason) between 1 and 200),
  created_by uuid, created_at timestamptz not null default now());
alter table public.kiro_offers enable row level security;
revoke all on public.kiro_offers from anon, authenticated;
grant select, insert, update, delete on public.kiro_offers to service_role;

create or replace function public.kiro_quote_for(p_company uuid) returns jsonb
language plpgsql stable security definer set search_path = public, pg_temp as $$
declare q jsonb := public.kiro_plan_quote(); o public.kiro_offers; list bigint; base bigint; gst bigint;
begin
  list := (q->>'base_paise')::bigint;
  select * into o from public.kiro_offers where company_id = p_company and ends_at > now();
  if not found then return q || jsonb_build_object('list_paise', list, 'list_total_paise', (q->>'total_paise')::bigint, 'discount_paise', 0); end if;
  base := case o.kind when 'percent' then round(list * (100 - least(o.value, 99)) / 100.0)::bigint
                      when 'amount_off' then list - o.value
                      else o.value end;
  base := greatest(85, least(base, list));                -- never below Rs 1.00 with GST, never above the plan price
  gst := round(base * 1800 / 10000.0)::bigint;
  return jsonb_build_object('plan', q->>'plan', 'list_paise', list, 'list_total_paise', (q->>'total_paise')::bigint, 'discount_paise', list - base, 'base_paise', base,
    'gst_bp', 1800, 'gst_paise', gst, 'total_paise', base + gst, 'months', 12, 'currency', 'INR',
    'offer', jsonb_build_object('kind', o.kind, 'value', o.value, 'ends_at', o.ends_at, 'reason', o.reason));
end $$;
revoke all on function public.kiro_quote_for(uuid) from public, anon, authenticated;
grant execute on function public.kiro_quote_for(uuid) to service_role;

-- ---------------------------------------------------------------- the portal: give, list and remove discounts
create or replace function public.admin_set_offer(p jsonb) returns jsonb
language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare v_role text := public.portal_need(array['founder','ceo']); cid uuid; v_kind text := p->>'kind'; v_val bigint;
  v_days int; v_reason text := btrim(coalesce(p->>'reason', '')); v_no text; v_end timestamptz; q jsonb;
begin
  begin cid := (p->>'company_id')::uuid; exception when others then raise exception 'invalid_input: shop' using errcode = '22023'; end;
  select shop_no into v_no from public.companies where id = cid;
  if v_no is null then raise exception 'invalid_input: no such shop' using errcode = '22023'; end if;
  if v_kind not in ('percent', 'amount_off', 'price') then raise exception 'invalid_input: choose percent off, Rs off or a special price' using errcode = '22023'; end if;
  begin v_val := (p->>'value')::bigint; v_days := (p->>'days')::int; exception when others then raise exception 'invalid_input: numbers only' using errcode = '22023'; end;
  if v_kind = 'percent' and (v_val is null or v_val not between 1 and 99) then raise exception 'invalid_input: percent must be 1 to 99' using errcode = '22023'; end if;
  if v_kind in ('amount_off', 'price') and (v_val is null or v_val < 1 or v_val > 1499900) then raise exception 'invalid_input: amount must be between Rs 0.01 and Rs 14,999' using errcode = '22023'; end if;
  if v_days is null or v_days not between 1 and 366 then raise exception 'invalid_input: days must be 1 to 366' using errcode = '22023'; end if;
  if char_length(v_reason) not between 1 and 200 then raise exception 'invalid_input: write a short reason' using errcode = '22023'; end if;
  v_end := now() + make_interval(days => v_days);
  insert into public.kiro_offers (company_id, kind, value, ends_at, reason, created_by)
  values (cid, v_kind, v_val, v_end, v_reason, auth.uid())
  on conflict (company_id) do update set kind = excluded.kind, value = excluded.value, ends_at = excluded.ends_at,
    reason = excluded.reason, created_by = excluded.created_by, created_at = now();
  q := public.kiro_quote_for(cid);
  insert into public.audit_log (company_id, actor_user_id, action, detail)
  values (cid, auth.uid(), 'KIRO plan discount given', v_kind || ' ' || v_val || ' until ' || to_char(v_end, 'DD Mon YYYY') || ': '
    || v_reason || '. New total Rs ' || to_char((q->>'total_paise')::bigint / 100.0, 'FM9999990.00') || ' (by ' || v_role || ')');
  return jsonb_build_object('ok', true, 'shop_no', v_no, 'ends_at', v_end, 'quote', q);
end $$;
revoke all on function public.admin_set_offer(jsonb) from public, anon;
grant execute on function public.admin_set_offer(jsonb) to authenticated;

create or replace function public.admin_clear_offer(p_company uuid) returns jsonb
language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare v_role text := public.portal_need(array['founder','ceo']); n int;
begin
  delete from public.kiro_offers where company_id = p_company; get diagnostics n = row_count;
  if n > 0 then insert into public.audit_log (company_id, actor_user_id, action, detail)
    values (p_company, auth.uid(), 'KIRO plan discount removed', 'by ' || v_role); end if;
  return jsonb_build_object('ok', true, 'removed', n > 0);
end $$;
revoke all on function public.admin_clear_offer(uuid) from public, anon;
grant execute on function public.admin_clear_offer(uuid) to authenticated;

create or replace function public.admin_offers() returns setof jsonb
language plpgsql stable security definer set search_path = public, pg_temp as $$
begin
  perform public.portal_need(array['founder','ceo']);
  return query select jsonb_build_object('company_id', o.company_id, 'shop_no', c.shop_no, 'shop_name', c.name, 'kind', o.kind,
      'value', o.value, 'ends_at', o.ends_at, 'reason', o.reason, 'live', o.ends_at > now(), 'quote', public.kiro_quote_for(o.company_id))
    from public.kiro_offers o join public.companies c on c.id = o.company_id order by o.ends_at desc;
end $$;
revoke all on function public.admin_offers() from public, anon;
grant execute on function public.admin_offers() to authenticated;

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

-- The owner's live Razorpay test: KR-IN-00007 pays Rs 1.00 (85 + 15 paise GST) for 24 hours (only if that shop exists).
insert into public.kiro_offers (company_id, kind, value, ends_at, reason)
select id, 'price', 85, now() + interval '24 hours', 'Owner test of live Razorpay, 29 Dec 2026'
  from public.companies where shop_no = 'KR-IN-00007'
on conflict (company_id) do update set kind = 'price', value = 85, ends_at = now() + interval '24 hours';

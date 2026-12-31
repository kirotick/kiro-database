-- 0034_razorpay_switch.sql  (KIRO, 31 Dec 2026). Safe to run twice.
-- Owner request, 31 Dec 2026: a switch in the founder portal to turn KIRO's own Razorpay payments off and on.
--   * Covers only payments TO KIRO (the yearly plan, paid through KIRO's Razorpay account by the "account" function).
--   * Shops' own Razorpay (their customers paying the shop) is not touched: that is the shop's money and account.
--   * Off: no new Razorpay payment link is made. A payment already made is still checked and recorded (pay_check),
--     so nobody who has paid is lost. The founder can still record a plan payment by hand in the portal.
--   * Only the founder can change it; every change is in the portal activity log with the reason.
-- Needs 0011 (portal) and 0026 (plan payments).

create table if not exists public.kiro_switches (
  id int primary key default 1 check (id = 1),
  razorpay_on boolean not null default true,
  changed_at timestamptz,
  changed_by uuid,
  reason text check (reason is null or char_length(reason) <= 200)
);
alter table public.kiro_switches enable row level security;   -- no policies: only the functions below
revoke all on public.kiro_switches from anon, authenticated;
insert into public.kiro_switches (id) values (1) on conflict (id) do nothing;

-- Is paying KIRO by Razorpay switched on? Read by the "account" function (and safe for anyone to ask: yes or no).
create or replace function public.kiro_pay_open() returns boolean
language sql stable security definer set search_path = public, pg_temp as $$
  select coalesce((select razorpay_on from public.kiro_switches where id = 1), true)
$$;
revoke all on function public.kiro_pay_open() from public;
grant execute on function public.kiro_pay_open() to anon, authenticated, service_role;

-- The portal: read the switch (founder and CEO, who see Payments) and change it (founder only).
create or replace function public.admin_switches() returns jsonb
language plpgsql stable security definer set search_path = public, pg_temp as $$
declare s public.kiro_switches;
begin
  perform public.portal_need(array['founder', 'ceo']);
  select * into s from public.kiro_switches where id = 1;
  return jsonb_build_object('razorpay_on', coalesce(s.razorpay_on, true), 'changed_at', s.changed_at, 'reason', s.reason);
end $$;
revoke all on function public.admin_switches() from public, anon;
grant execute on function public.admin_switches() to authenticated;

create or replace function public.admin_set_razorpay(p_on boolean, p_reason text) returns jsonb
language plpgsql security definer set search_path = public, pg_temp as $$
declare v_reason text := nullif(btrim(regexp_replace(coalesce(p_reason, ''), '[\u0000-\u001f<>]', '', 'g')), '');
begin
  perform public.portal_need(array['founder']);
  if p_on is null then raise exception 'invalid_input: on or off' using errcode = '22023'; end if;
  if not p_on and (v_reason is null or char_length(v_reason) < 3) then raise exception 'invalid_input: say why payments are turned off' using errcode = '22023'; end if;
  if char_length(coalesce(v_reason, '')) > 200 then raise exception 'invalid_input: reason too long (200 signs at most)' using errcode = '22023'; end if;
  update public.kiro_switches set razorpay_on = p_on, changed_at = now(), changed_by = auth.uid(), reason = v_reason where id = 1;
  perform public.portal_log(case when p_on then 'Razorpay payments on' else 'Razorpay payments off' end, 'razorpay', coalesce(v_reason, ''));
  return jsonb_build_object('ok', true, 'razorpay_on', p_on);
end $$;
revoke all on function public.admin_set_razorpay(boolean, text) from public, anon;
grant execute on function public.admin_set_razorpay(boolean, text) to authenticated;

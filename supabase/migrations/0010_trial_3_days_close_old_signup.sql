-- KIRO 0010 (15 Dec 2026): free trial is 3 days (owner decision), and the old signup function is closed.
-- 1. create_company_v2: same function as live, only the trial length changes from 14 to 3 days.
-- 2. create_company (old v1 signup): gave a 14-day trial every time and skipped the one-trial-per-person rule.
--    The app now calls create_company_v2 only, so signed-in users can no longer call the old one.
-- Safe to run twice.
CREATE OR REPLACE FUNCTION public.create_company_v2(p jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public', 'pg_temp'
AS $function$
declare
  v_uid uuid := auth.uid(); d public.country_defaults; cid uuid; phone text; mail text;
  v_tz text; v_cur text; v_sym text; v_minor smallint; v_name text := btrim(coalesce(p->>'name', ''));
  v_status text; v_end timestamptz; v_trial boolean;
begin
  if v_uid is null then raise exception 'not_signed_in' using errcode = '28000'; end if;
  if exists (select 1 from public.staff where user_id = v_uid and active) then raise exception 'already_has_shop: this login already has a shop' using errcode = '23505'; end if;
  select * into d from public.country_defaults where country_code = upper(coalesce(p->>'country_code', ''));
  if not found then raise exception 'invalid_country' using errcode = '22023'; end if;
  if char_length(v_name) not between 1 and 80 then raise exception 'invalid_input: business name must be 1 to 80 characters' using errcode = '22023'; end if;
  if coalesce(p->>'outlet_type', '') not in ('restaurant','cafe','food_truck','cloud_kitchen','bar','bakery','qsr','other') then
    raise exception 'invalid_input: choose an outlet type' using errcode = '22023';
  end if;
  phone := right(coalesce(auth.jwt() ->> 'phone', ''), 10);
  if phone !~ '^[6-9][0-9]{9}$' then phone := null; end if;
  mail := nullif(lower(coalesce(auth.jwt() ->> 'email', '')), '');
  if phone is null and mail is null then raise exception 'invalid_input: your login needs an email or an Indian mobile number' using errcode = '22023'; end if;

  v_tz := coalesce(nullif(p->>'timezone', ''), d.default_timezone);
  if not public.is_valid_timezone(v_tz) then v_tz := d.default_timezone; end if;
  v_cur := d.currency_code; v_sym := d.currency_symbol; v_minor := d.currency_minor_unit;
  if d.country_code = 'ZZ' then
    v_cur := upper(coalesce(nullif(p->>'currency_code', ''), d.currency_code));
    if v_cur !~ '^[A-Z]{3}$' then raise exception 'invalid_currency' using errcode = '22023'; end if;
    v_sym := coalesce(nullif(btrim(p->>'currency_symbol'), ''), v_cur);
    v_minor := coalesce((p->>'currency_minor_unit')::smallint, 2);
    if v_minor not between 0 and 3 then raise exception 'invalid_currency' using errcode = '22023'; end if;
  end if;

  insert into public.companies (name, country_code, outlet_type, currency_code, currency_minor_unit, currency_symbol, locale, timezone,
    date_format, tax_system, tax_label, prices_include_tax, receipt_title)
  values (v_name, d.country_code, p->>'outlet_type', v_cur, v_minor, v_sym, d.locale, v_tz, d.date_format, d.tax_system, d.tax_label,
    d.prices_include_tax, d.receipt_title)
  returning id into cid;

  insert into public.tax_rates (company_id, name, rate_bp, components, is_default)
  values (cid, 'Standard rate', public.taxes_total_bp(d.default_taxes), d.default_taxes, true);

  insert into public.trial_claims (user_id, company_id) values (v_uid, cid) on conflict (user_id) do nothing;
  v_trial := found;
  v_status := case when v_trial then 'trial' else 'incomplete' end;
  v_end := case when v_trial then now() + interval '3 days' else now() end;
  insert into public.subscriptions (company_id, plan_code, status, current_period_end, trial_ends_at)
  values (cid, 'pro', v_status, v_end, case when v_trial then v_end end);

  insert into public.staff (company_id, user_id, mobile, email, name, role)
  values (cid, v_uid, phone, mail, left(v_name, 40), 'owner');
  insert into public.audit_log (company_id, actor_user_id, action, detail)
  values (cid, v_uid, 'Company created', v_name || ' (' || d.country_code || ')');

  return jsonb_build_object('org_id', cid, 'company_id', cid, 'subscription_status', case when v_trial then 'trialing' else 'incomplete' end,
                            'trial_ends_at', case when v_trial then v_end end);
end $function$;

revoke all on function public.create_company(text, text, text) from public, anon, authenticated;

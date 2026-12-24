-- 0017_online_payments_paytm.sql  (KIRO, 24 Dec 2026)
-- Owner request 24 Dec 2026 (paytmpayments.com/docs): customers can pay shop bills with Paytm, the third gateway
-- next to Razorpay (0009) and PhonePe (0015). Same safety model: each shop links ITS OWN Paytm for Business account
-- (MID + Merchant Key), money goes straight to the shop, KIRO only creates the payment and checks it.
-- Paytm Payments Services Ltd holds RBI Payment Aggregator authorisation (online 26 Nov 2025; offline 17 Dec 2025).
--
-- Product: Paytm Dynamic QR (Create QR Code API): a UPI QR for exactly the bill amount, shown on the cashier's
-- screen and paid from any UPI app. Paytm's default QR life is 10 minutes.
-- Rules (as for PhonePe)
--  * The Merchant Key lives only in Supabase Vault (it signs and checks every request and webhook).
--  * Only Paytm's Transaction Status API answer "TXN_SUCCESS, exactly this amount" marks a bill paid; paid is final.
--  * Status checks use the same polite schedule as PhonePe (pp_next_gap): first after 20 s, then 3/6/10/30 s, 1 min.
-- Needs 0015 and 0016. Safe to run twice.

-- ---------- 1. accounts: Razorpay, PhonePe or Paytm ----------
alter table public.shop_payment_accounts drop constraint if exists spa_provider_ok;
alter table public.shop_payment_accounts add constraint spa_provider_ok check (provider in ('razorpay','phonepe','paytm'));
alter table public.shop_payment_accounts drop constraint if exists spa_keys_ok;
alter table public.shop_payment_accounts add constraint spa_keys_ok check (
  (provider = 'razorpay' and key_id ~ '^rzp_(test|live)_[A-Za-z0-9]{8,32}$' and (mode = 'live') = (key_id like 'rzp_live_%')
     and client_version is null and webhook_hash is null)
  or (provider = 'phonepe' and key_id ~ '^[A-Za-z0-9_-]{4,80}$' and client_version between 1 and 999 and webhook_hash ~ '^[0-9a-f]{64}$')
  or (provider = 'paytm' and key_id ~ '^[A-Za-z0-9]{5,40}$' and client_version is null and webhook_hash is null));

-- ---------- 2. payments: Paytm QR data ----------
alter table public.online_payments drop constraint if exists op_provider_ok;
alter table public.online_payments add constraint op_provider_ok check (provider in ('razorpay','phonepe','paytm'));
alter table public.online_payments add column if not exists qr_data text;
alter table public.online_payments drop constraint if exists op_phonepe_fields;
alter table public.online_payments drop constraint if exists op_gateway_fields;
alter table public.online_payments add constraint op_gateway_fields check (
  (merchant_order_id is null or merchant_order_id ~ '^KIRO[0-9a-f]{32}$')
  and (gateway_order_id is null or gateway_order_id ~ '^[A-Za-z0-9_.:-]{4,100}$')
  and (checkout_url is null or (char_length(checkout_url) <= 2048 and checkout_url ~ '^https://([A-Za-z0-9-]+\.)*phonepe\.com/'))
  and (qr_data is null or (provider = 'paytm' and char_length(qr_data) <= 1024 and qr_data ~ '^upi://pay\?'))
  and (gateway_txn_id is null or gateway_txn_id ~ '^[A-Za-z0-9_-]{6,64}$'));
drop index if exists public.online_payments_phonepe_due;
create index if not exists online_payments_checks_due on public.online_payments (next_check_at) where provider in ('phonepe','paytm') and status = 'created';

-- ---------- 3. server-only functions ----------
create or replace function public.pt_save_account(p_company uuid, p_user uuid, p_mid text, p_key text, p_mode text)
returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v_old uuid; v_new uuid;
begin
  if public.pay_role(p_company, p_user) is distinct from 'owner' then
    raise exception 'not_allowed: only the owner can connect Paytm' using errcode = '42501';
  end if;
  if p_mid is null or p_mid !~ '^[A-Za-z0-9]{5,40}$' then raise exception 'invalid_input: MID looks wrong' using errcode = '22023'; end if;
  -- Paytm signs with AES-128, so the Merchant Key is exactly 16 characters.
  if p_key is null or char_length(p_key) <> 16 or p_key ~ '\s' then raise exception 'invalid_input: the Merchant Key has 16 characters' using errcode = '22023'; end if;
  if p_mode not in ('test','live') then raise exception 'invalid_input: mode' using errcode = '22023'; end if;
  select secret_id into v_old from public.shop_payment_accounts where company_id = p_company for update;
  if v_old is not null and exists (select 1 from vault.secrets where id = v_old) then
    perform vault.update_secret(v_old, p_key); v_new := v_old;
  else
    v_new := vault.create_secret(p_key, 'kiro_paytm_' || p_company::text || '_' || extract(epoch from clock_timestamp())::bigint,
                                 'Paytm merchant key for one KIRO shop');
  end if;
  insert into public.shop_payment_accounts (company_id, provider, key_id, mode, secret_id, connected_by, client_version, webhook_hash)
  values (p_company, 'paytm', p_mid, p_mode, v_new, p_user, null, null)
  on conflict (company_id) do update set provider = 'paytm', key_id = excluded.key_id, mode = excluded.mode, secret_id = excluded.secret_id,
    connected_by = excluded.connected_by, connected_at = now(), client_version = null, webhook_hash = null;
  delete from public.phonepe_tokens where company_id = p_company;
  insert into public.audit_log (company_id, actor_user_id, action, detail)
  values (p_company, p_user, 'Paytm connected', p_mode || ' mode, MID ' || left(p_mid, 6) || '…' || right(p_mid, 3));
  return jsonb_build_object('provider', 'paytm', 'mid', p_mid, 'mode', p_mode);
end $$;

-- p_user null = the server itself (webhook, reconcile job).
create or replace function public.pt_creds_for(p_company uuid, p_user uuid)
returns table (mid text, merchant_key text, mode text) language plpgsql stable security definer set search_path = public, pg_temp as $$
begin
  if p_user is not null and coalesce(public.pay_role(p_company, p_user), '') not in ('owner','manager','cashier') then
    raise exception 'not_allowed: you cannot take payments for this shop' using errcode = '42501';
  end if;
  return query select a.key_id, d.decrypted_secret::text, a.mode
    from public.shop_payment_accounts a join vault.decrypted_secrets d on d.id = a.secret_id
    where a.company_id = p_company and a.provider = 'paytm';
end $$;

create or replace function public.pt_begin(p_company uuid, p_user uuid, p_bill_ref text, p_invoice text, p_amount bigint, p_mode text)
returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v_id uuid;
begin
  if coalesce(public.pay_role(p_company, p_user), '') not in ('owner','manager','cashier') then
    raise exception 'not_allowed: you cannot take payments for this shop' using errcode = '42501';
  end if;
  if not public.company_active(p_company) then raise exception 'plan_ended: this shop''s plan has ended' using errcode = '42501'; end if;
  if p_bill_ref is null or p_bill_ref !~ '^[A-Za-z0-9_-]{1,64}$' then raise exception 'invalid_input: bill reference' using errcode = '22023'; end if;
  if p_invoice is not null and char_length(p_invoice) > 40 then raise exception 'invalid_input: bill number too long' using errcode = '22023'; end if;
  if p_amount is null or p_amount < 100 or p_amount > 50000000 then
    raise exception 'invalid_input: online payments must be between ₹1 and ₹5,00,000' using errcode = '22023';
  end if;
  if (select count(*) from public.online_payments where company_id = p_company and created_at > now() - interval '10 minutes') >= 60 then
    raise exception 'too_many: too many payment links in 10 minutes, wait a little' using errcode = '54000';
  end if;
  v_id := gen_random_uuid();
  insert into public.online_payments (id, company_id, provider, mode, bill_ref, invoice_no, amount_paise, created_by, merchant_order_id,
    expires_at, next_check_at)
  values (v_id, p_company, 'paytm', p_mode, p_bill_ref, nullif(btrim(p_invoice), ''), p_amount, p_user, 'KIRO' || replace(v_id::text, '-', ''),
    now() + interval '10 minutes', now() + interval '20 seconds');
  return jsonb_build_object('id', v_id, 'merchant_order_id', 'KIRO' || replace(v_id::text, '-', ''));
end $$;

create or replace function public.pt_qr_created(p_id uuid, p_qr_id text, p_qr_data text)
returns void language plpgsql security definer set search_path = public, pg_temp as $$
begin
  update public.online_payments set status = 'created', gateway_order_id = p_qr_id, qr_data = p_qr_data, updated_at = now()
   where id = p_id and status = 'creating' and provider = 'paytm';
  if not found then raise exception 'bad_state' using errcode = '55000'; end if;
end $$;

create or replace function public.pt_find(p_company uuid, p_merchant_order text)
returns setof public.online_payments language sql stable security definer set search_path = public, pg_temp as $$
  select * from public.online_payments where company_id = p_company and provider = 'paytm' and merchant_order_id = p_merchant_order
$$;

-- The status schedule and reconcile list now serve PhonePe and Paytm.
create or replace function public.pp_take_check(p_id uuid)
returns boolean language plpgsql security definer set search_path = public, pg_temp as $$
declare r public.online_payments;
begin
  select * into r from public.online_payments where id = p_id for update;
  if not found or r.provider not in ('phonepe','paytm') or r.status <> 'created' then return false; end if;
  if r.next_check_at is not null and r.next_check_at > now() then return false; end if;
  update public.online_payments set checks = checks + 1, next_check_at = now() + public.pp_next_gap(now() - created_at) where id = p_id;
  return true;
end $$;
drop function if exists public.pp_due(integer);
create function public.pp_due(p_limit integer)
returns table (id uuid, company_id uuid, provider text) language sql stable security definer set search_path = public, pg_temp as $$
  select o.id, o.company_id, o.provider from public.online_payments o
   where o.provider in ('phonepe','paytm') and o.status = 'created' and o.next_check_at <= now()
   order by o.next_check_at limit greatest(1, least(coalesce(p_limit, 50), 200))
$$;

create or replace function public.pay_mark(p_id uuid, p_status text, p_payment text, p_method text, p_amount_paid bigint, p_reason text)
returns text language plpgsql security definer set search_path = public, pg_temp as $$
declare r public.online_payments; v_name text;
begin
  select * into r from public.online_payments where id = p_id for update;
  if not found then raise exception 'not_found' using errcode = 'P0002'; end if;
  if r.status in ('paid','cancelled','expired','failed') then return r.status; end if;   -- final states never change
  v_name := case r.provider when 'phonepe' then 'PhonePe' when 'paytm' then 'Paytm' else 'Razorpay' end;
  if p_status = 'paid' then
    if r.status <> 'created' then raise exception 'bad_state' using errcode = '55000'; end if;
    if p_amount_paid is distinct from r.amount_paise then raise exception 'amount_mismatch' using errcode = '22023'; end if;
    if r.provider in ('phonepe','paytm') then
      update public.online_payments set status = 'paid', gateway_txn_id = p_payment,
        method = case when p_method in ('upi','card','netbanking','wallet','emi','bank_transfer') then p_method else 'other' end,
        paid_at = now(), updated_at = now(), next_check_at = null where id = p_id;
    else
      update public.online_payments set status = 'paid', gateway_payment_id = p_payment,
        method = case when p_method in ('upi','card','netbanking','wallet','emi','bank_transfer') then p_method else 'other' end,
        paid_at = now(), updated_at = now() where id = p_id;
    end if;
    insert into public.audit_log (company_id, actor_user_id, action, detail)
    values (r.company_id, r.created_by, 'Online payment received',
            v_name || ' ' || r.mode || ', ₹' || to_char(r.amount_paise / 100.0, 'FM99999990.00') || ', bill ' || coalesce(r.invoice_no, r.bill_ref) || ', ' || p_payment);
  elsif p_status in ('cancelled','expired','failed') then
    update public.online_payments set status = p_status, fail_reason = left(p_reason, 200), updated_at = now(), next_check_at = null where id = p_id;
  else
    raise exception 'invalid_input: status' using errcode = '22023';
  end if;
  return p_status;
end $$;

create or replace function public.pay_remove_keys(p_company uuid, p_user uuid)
returns void language plpgsql security definer set search_path = public, pg_temp as $$
declare v_sid uuid; v_prov text;
begin
  if public.pay_role(p_company, p_user) is distinct from 'owner' then
    raise exception 'not_allowed: only the owner can disconnect online payments' using errcode = '42501';
  end if;
  delete from public.shop_payment_accounts where company_id = p_company returning secret_id, provider into v_sid, v_prov;
  delete from public.phonepe_tokens where company_id = p_company;
  if v_sid is not null then
    delete from vault.secrets where id = v_sid;
    insert into public.audit_log (company_id, actor_user_id, action, detail)
    values (p_company, p_user, case v_prov when 'phonepe' then 'PhonePe' when 'paytm' then 'Paytm' else 'Razorpay' end || ' disconnected', '');
  end if;
end $$;

do $$ declare f text; begin
  foreach f in array array[
    'public.pt_save_account(uuid,uuid,text,text,text)', 'public.pt_creds_for(uuid,uuid)', 'public.pt_begin(uuid,uuid,text,text,bigint,text)',
    'public.pt_qr_created(uuid,text,text)', 'public.pt_find(uuid,text)', 'public.pp_take_check(uuid)', 'public.pp_due(integer)',
    'public.pay_mark(uuid,text,text,text,bigint,text)', 'public.pay_remove_keys(uuid,uuid)'] loop
    execute 'revoke all on function ' || f || ' from public, anon, authenticated';
    execute 'grant execute on function ' || f || ' to service_role';
  end loop;
end $$;

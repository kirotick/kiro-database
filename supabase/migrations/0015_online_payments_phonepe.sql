-- 0015_online_payments_phonepe.sql  (KIRO, 24 Dec 2026)
-- Owner decision 24 Dec 2026: customers can pay shop bills through PhonePe Payment Gateway (Standard Checkout v2),
-- built to PhonePe's developer rules (developer.phonepe.com, Merchant Integration Checklist).
-- Same safety model as Razorpay (0009): each shop links its OWN PhonePe Business account, the money goes straight to
-- the shop, KIRO only creates the payment and checks it (no payment-aggregator role, so no RBI authorisation needed).
--
-- Rules
--  * A shop uses one online gateway at a time: Razorpay or PhonePe (shop_payment_accounts.provider).
--  * The PhonePe Client Secret lives only in Supabase Vault. The webhook password is never stored: only
--    SHA-256("username:password"), which is exactly what PhonePe sends in the webhook's Authorization header.
--  * The access token is cached server-side and reused until 5 minutes before expires_at (PhonePe rule: do not ask
--    for a new token before every call).
--  * merchantOrderId is unique per payment (KIRO + the payment id). Amount is in paise. Only PhonePe's own root
--    "state" = COMPLETED with exactly the bill amount marks a payment paid; paid is final.
--  * Status checks follow PhonePe's schedule (first after 20 s, then 3 s, 6 s, 10 s, 30 s, then every minute):
--    next_check_at is kept per payment and the server does not call PhonePe before it.
-- Needs 0009. Safe to run twice.

-- ---------- 1. accounts: Razorpay or PhonePe ----------
alter table public.shop_payment_accounts drop constraint if exists shop_payment_accounts_provider_check;
alter table public.shop_payment_accounts drop constraint if exists shop_payment_accounts_key_id_check;
alter table public.shop_payment_accounts drop constraint if exists shop_payment_accounts_check;
alter table public.shop_payment_accounts add column if not exists client_version integer;
alter table public.shop_payment_accounts add column if not exists webhook_hash text;
do $$ begin
  if not exists (select 1 from pg_constraint where conname = 'spa_provider_ok') then
    alter table public.shop_payment_accounts add constraint spa_provider_ok check (provider in ('razorpay','phonepe'));
  end if;
  if not exists (select 1 from pg_constraint where conname = 'spa_keys_ok') then
    alter table public.shop_payment_accounts add constraint spa_keys_ok check (
      (provider = 'razorpay' and key_id ~ '^rzp_(test|live)_[A-Za-z0-9]{8,32}$' and (mode = 'live') = (key_id like 'rzp_live_%')
         and client_version is null and webhook_hash is null)
      or
      (provider = 'phonepe' and key_id ~ '^[A-Za-z0-9_-]{4,80}$' and client_version between 1 and 999
         and webhook_hash ~ '^[0-9a-f]{64}$'));
  end if;
end $$;

-- Token cache: server only (no grants at all to browser roles).
create table if not exists public.phonepe_tokens (
  company_id uuid primary key references public.companies(id) on delete cascade,
  access_token text not null check (char_length(access_token) between 10 and 4000),
  expires_at timestamptz not null,
  saved_at timestamptz not null default now()
);
alter table public.phonepe_tokens enable row level security;
revoke all on public.phonepe_tokens from public, anon, authenticated;

-- ---------- 2. payments: PhonePe fields ----------
alter table public.online_payments drop constraint if exists online_payments_provider_check;
do $$ declare c record; begin
  -- 0009's unnamed "paid needs a Razorpay payment id" rule becomes provider-aware below.
  for c in select conname from pg_constraint where conrelid = 'public.online_payments'::regclass and contype = 'c'
            and pg_get_constraintdef(oid) like '%gateway_payment_id IS NOT NULL%' and conname <> 'op_paid_needs_id' loop
    execute 'alter table public.online_payments drop constraint ' || quote_ident(c.conname);
  end loop;
end $$;
alter table public.online_payments add column if not exists merchant_order_id text;
alter table public.online_payments add column if not exists gateway_order_id text;
alter table public.online_payments add column if not exists checkout_url text;
alter table public.online_payments add column if not exists gateway_txn_id text;
alter table public.online_payments add column if not exists expires_at timestamptz;
alter table public.online_payments add column if not exists next_check_at timestamptz;
alter table public.online_payments add column if not exists checks integer not null default 0;
do $$ begin
  if not exists (select 1 from pg_constraint where conname = 'op_provider_ok') then
    alter table public.online_payments add constraint op_provider_ok check (provider in ('razorpay','phonepe'));
  end if;
  if not exists (select 1 from pg_constraint where conname = 'op_phonepe_fields') then
    alter table public.online_payments add constraint op_phonepe_fields check (
      (merchant_order_id is null or merchant_order_id ~ '^KIRO[0-9a-f]{32}$')
      and (gateway_order_id is null or gateway_order_id ~ '^[A-Za-z0-9_-]{6,64}$')
      and (checkout_url is null or (char_length(checkout_url) <= 2048 and checkout_url ~ '^https://([A-Za-z0-9-]+\.)*phonepe\.com/'))
      and (gateway_txn_id is null or gateway_txn_id ~ '^[A-Za-z0-9_-]{6,64}$'));
  end if;
  if not exists (select 1 from pg_constraint where conname = 'op_paid_needs_id') then
    alter table public.online_payments add constraint op_paid_needs_id check (
      (status = 'paid') = (coalesce(gateway_payment_id, gateway_txn_id) is not null and paid_at is not null));
  end if;
end $$;
create unique index if not exists online_payments_merchant_order on public.online_payments (merchant_order_id) where merchant_order_id is not null;
create unique index if not exists online_payments_gateway_txn on public.online_payments (gateway_txn_id) where gateway_txn_id is not null;
create index if not exists online_payments_phonepe_due on public.online_payments (next_check_at) where provider = 'phonepe' and status = 'created';

-- Staff may see which gateway is connected (never secrets, token or webhook hash).
grant select (company_id, provider, key_id, mode, connected_at, client_version) on public.shop_payment_accounts to authenticated;

-- ---------- 3. server-only functions (called by the Edge Function "phonepe" as service_role) ----------
create or replace function public.pp_save_account(p_company uuid, p_user uuid, p_client_id text, p_client_version integer,
  p_secret text, p_mode text, p_webhook_hash text)
returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v_old uuid; v_new uuid;
begin
  if public.pay_role(p_company, p_user) is distinct from 'owner' then
    raise exception 'not_allowed: only the owner can connect PhonePe' using errcode = '42501';
  end if;
  if p_client_id is null or p_client_id !~ '^[A-Za-z0-9_-]{4,80}$' then raise exception 'invalid_input: Client ID looks wrong' using errcode = '22023'; end if;
  if p_client_version is null or p_client_version not between 1 and 999 then raise exception 'invalid_input: Client Version is a number like 1' using errcode = '22023'; end if;
  if p_secret is null or char_length(p_secret) not between 8 and 200 or p_secret ~ '\s' then raise exception 'invalid_input: Client Secret looks wrong' using errcode = '22023'; end if;
  if p_mode not in ('test','live') then raise exception 'invalid_input: mode' using errcode = '22023'; end if;
  if p_webhook_hash is null or p_webhook_hash !~ '^[0-9a-f]{64}$' then raise exception 'invalid_input: webhook username and password' using errcode = '22023'; end if;
  select secret_id into v_old from public.shop_payment_accounts where company_id = p_company for update;
  if v_old is not null and exists (select 1 from vault.secrets where id = v_old) then
    perform vault.update_secret(v_old, p_secret); v_new := v_old;
  else
    v_new := vault.create_secret(p_secret, 'kiro_phonepe_' || p_company::text || '_' || extract(epoch from clock_timestamp())::bigint,
                                 'PhonePe client secret for one KIRO shop');
  end if;
  insert into public.shop_payment_accounts (company_id, provider, key_id, mode, secret_id, connected_by, client_version, webhook_hash)
  values (p_company, 'phonepe', p_client_id, p_mode, v_new, p_user, p_client_version, p_webhook_hash)
  on conflict (company_id) do update set provider = 'phonepe', key_id = excluded.key_id, mode = excluded.mode, secret_id = excluded.secret_id,
    connected_by = excluded.connected_by, connected_at = now(), client_version = excluded.client_version, webhook_hash = excluded.webhook_hash;
  delete from public.phonepe_tokens where company_id = p_company;
  insert into public.audit_log (company_id, actor_user_id, action, detail)
  values (p_company, p_user, 'PhonePe connected', p_mode || ' mode, client ' || left(p_client_id, 6) || '…' || right(p_client_id, 3));
  return jsonb_build_object('provider', 'phonepe', 'client_id', p_client_id, 'mode', p_mode);
end $$;

-- Disconnect works for either gateway (0009's pay_remove_keys only names Razorpay in its messages).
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
    values (p_company, p_user, case v_prov when 'phonepe' then 'PhonePe disconnected' else 'Razorpay disconnected' end, '');
  end if;
end $$;

-- Razorpay calls must not pick up a PhonePe account.
create or replace function public.pay_keys_for(p_company uuid, p_user uuid)
returns table (key_id text, key_secret text, mode text) language plpgsql stable security definer set search_path = public, pg_temp as $$
begin
  if coalesce(public.pay_role(p_company, p_user), '') not in ('owner','manager','cashier') then
    raise exception 'not_allowed: you cannot take payments for this shop' using errcode = '42501';
  end if;
  return query select a.key_id, d.decrypted_secret::text, a.mode
    from public.shop_payment_accounts a join vault.decrypted_secrets d on d.id = a.secret_id
    where a.company_id = p_company and a.provider = 'razorpay';
end $$;

-- PhonePe credentials and the cached token for one call. p_user null = the server itself (webhook, reconcile job).
create or replace function public.pp_creds_for(p_company uuid, p_user uuid)
returns table (client_id text, client_version integer, client_secret text, mode text, webhook_hash text, access_token text, token_expires_at timestamptz)
language plpgsql stable security definer set search_path = public, pg_temp as $$
begin
  if p_user is not null and coalesce(public.pay_role(p_company, p_user), '') not in ('owner','manager','cashier') then
    raise exception 'not_allowed: you cannot take payments for this shop' using errcode = '42501';
  end if;
  return query select a.key_id, a.client_version, d.decrypted_secret::text, a.mode, a.webhook_hash, t.access_token, t.expires_at
    from public.shop_payment_accounts a join vault.decrypted_secrets d on d.id = a.secret_id
    left join public.phonepe_tokens t on t.company_id = a.company_id
    where a.company_id = p_company and a.provider = 'phonepe';
end $$;

create or replace function public.pp_token_save(p_company uuid, p_token text, p_expires_at timestamptz)
returns void language sql security definer set search_path = public, pg_temp as $$
  insert into public.phonepe_tokens (company_id, access_token, expires_at) values (p_company, p_token, p_expires_at)
  on conflict (company_id) do update set access_token = excluded.access_token, expires_at = excluded.expires_at, saved_at = now();
$$;

-- Start a PhonePe payment: the row (with its unique merchantOrderId) exists before PhonePe is called.
create or replace function public.pp_begin(p_company uuid, p_user uuid, p_bill_ref text, p_invoice text, p_amount bigint, p_mode text, p_expire_seconds integer)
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
  if p_expire_seconds is null or p_expire_seconds not between 300 and 3600 then raise exception 'invalid_input: expiry' using errcode = '22023'; end if;
  if (select count(*) from public.online_payments where company_id = p_company and created_at > now() - interval '10 minutes') >= 60 then
    raise exception 'too_many: too many payment links in 10 minutes, wait a little' using errcode = '54000';
  end if;
  v_id := gen_random_uuid();
  insert into public.online_payments (id, company_id, provider, mode, bill_ref, invoice_no, amount_paise, created_by, merchant_order_id,
    expires_at, next_check_at)
  values (v_id, p_company, 'phonepe', p_mode, p_bill_ref, nullif(btrim(p_invoice), ''), p_amount, p_user, 'KIRO' || replace(v_id::text, '-', ''),
    now() + make_interval(secs => p_expire_seconds), now() + interval '20 seconds');
  return jsonb_build_object('id', v_id, 'merchant_order_id', 'KIRO' || replace(v_id::text, '-', ''));
end $$;

create or replace function public.pp_order_created(p_id uuid, p_order_id text, p_url text, p_expires_at timestamptz)
returns void language plpgsql security definer set search_path = public, pg_temp as $$
begin
  update public.online_payments set status = 'created', gateway_order_id = p_order_id, checkout_url = p_url,
         expires_at = coalesce(p_expires_at, expires_at), updated_at = now()
   where id = p_id and status = 'creating' and provider = 'phonepe';
  if not found then raise exception 'bad_state' using errcode = '55000'; end if;
end $$;

-- PhonePe's status-check schedule (Merchant Integration Checklist): first check 20-25 s after creating the payment,
-- then every 3 s for 30 s, every 6 s for 60 s, every 10 s for 60 s, every 30 s for 60 s, then every minute.
create or replace function public.pp_next_gap(p_age interval) returns interval language sql immutable set search_path = pg_catalog, pg_temp as $$
  select case when p_age < interval '20 seconds' then interval '20 seconds' - p_age
              when p_age < interval '50 seconds' then interval '3 seconds'
              when p_age < interval '110 seconds' then interval '6 seconds'
              when p_age < interval '170 seconds' then interval '10 seconds'
              when p_age < interval '230 seconds' then interval '30 seconds'
              else interval '60 seconds' end
$$;

-- Returns true if PhonePe may be asked now (and books the next slot), false if it is too early.
create or replace function public.pp_take_check(p_id uuid)
returns boolean language plpgsql security definer set search_path = public, pg_temp as $$
declare r public.online_payments;
begin
  select * into r from public.online_payments where id = p_id for update;
  if not found or r.provider <> 'phonepe' or r.status <> 'created' then return false; end if;
  if r.next_check_at is not null and r.next_check_at > now() then return false; end if;
  update public.online_payments set checks = checks + 1, next_check_at = now() + public.pp_next_gap(now() - created_at) where id = p_id;
  return true;
end $$;

-- The only way a payment changes state (both gateways). 'paid' needs the gateway's id and the exact amount; paid is final.
create or replace function public.pay_mark(p_id uuid, p_status text, p_payment text, p_method text, p_amount_paid bigint, p_reason text)
returns text language plpgsql security definer set search_path = public, pg_temp as $$
declare r public.online_payments;
begin
  select * into r from public.online_payments where id = p_id for update;
  if not found then raise exception 'not_found' using errcode = 'P0002'; end if;
  if r.status in ('paid','cancelled','expired','failed') then return r.status; end if;   -- final states never change
  if p_status = 'paid' then
    if r.status <> 'created' then raise exception 'bad_state' using errcode = '55000'; end if;
    if p_amount_paid is distinct from r.amount_paise then raise exception 'amount_mismatch' using errcode = '22023'; end if;
    if r.provider = 'phonepe' then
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
            case r.provider when 'phonepe' then 'PhonePe ' else 'Razorpay ' end || r.mode || ', ₹' || to_char(r.amount_paise / 100.0, 'FM99999990.00')
            || ', bill ' || coalesce(r.invoice_no, r.bill_ref) || ', ' || p_payment);
  elsif p_status in ('cancelled','expired','failed') then
    update public.online_payments set status = p_status, fail_reason = left(p_reason, 200), updated_at = now(), next_check_at = null where id = p_id;
  else
    raise exception 'invalid_input: status' using errcode = '22023';
  end if;
  return p_status;
end $$;

-- Webhook and reconcile job: find a payment by its merchantOrderId inside one shop.
create or replace function public.pp_find(p_company uuid, p_merchant_order text)
returns setof public.online_payments language sql stable security definer set search_path = public, pg_temp as $$
  select * from public.online_payments where company_id = p_company and provider = 'phonepe' and merchant_order_id = p_merchant_order
$$;

-- Reconcile job: PhonePe payments still waiting whose next check is due (oldest first, at most p_limit).
create or replace function public.pp_due(p_limit integer)
returns table (id uuid, company_id uuid) language sql stable security definer set search_path = public, pg_temp as $$
  select o.id, o.company_id from public.online_payments o
   where o.provider = 'phonepe' and o.status = 'created' and o.next_check_at <= now()
   order by o.next_check_at limit greatest(1, least(coalesce(p_limit, 50), 200))
$$;

do $$ declare f text; begin
  foreach f in array array[
    'public.pp_save_account(uuid,uuid,text,integer,text,text,text)', 'public.pay_remove_keys(uuid,uuid)', 'public.pay_keys_for(uuid,uuid)',
    'public.pp_creds_for(uuid,uuid)', 'public.pp_token_save(uuid,text,timestamptz)', 'public.pp_begin(uuid,uuid,text,text,bigint,text,integer)',
    'public.pp_order_created(uuid,text,text,timestamptz)', 'public.pp_take_check(uuid)', 'public.pay_mark(uuid,text,text,text,bigint,text)',
    'public.pp_find(uuid,text)', 'public.pp_due(integer)'] loop
    execute 'revoke all on function ' || f || ' from public, anon, authenticated';
    execute 'grant execute on function ' || f || ' to service_role';
  end loop;
end $$;
revoke all on function public.pp_next_gap(interval) from public, anon, authenticated;
grant execute on function public.pp_next_gap(interval) to service_role;

-- Reconcile job: one payment row by id, for the server itself (no user).
create or replace function public.pay_get_server(p_id uuid)
returns setof public.online_payments language sql stable security definer set search_path = public, pg_temp as $$
  select * from public.online_payments where id = p_id
$$;
revoke all on function public.pay_get_server(uuid) from public, anon, authenticated;
grant execute on function public.pay_get_server(uuid) to service_role;

-- The signed-in person's shop and role, for the app's Online payments screen (QR-linked devices included, see 0014).
-- Only their own row; nothing secret.
create or replace function public.my_shop()
returns jsonb language sql stable security definer set search_path = public, pg_temp as $$
  select jsonb_build_object('company', jsonb_build_object('id', c.id, 'name', c.name, 'shop_no', c.shop_no), 'role', s.role)
    from public.staff s join public.companies c on c.id = s.company_id
   where s.user_id = auth.uid() and s.active
   order by s.created_at limit 1
$$;
revoke all on function public.my_shop() from public, anon;
grant execute on function public.my_shop() to authenticated;

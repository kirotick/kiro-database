-- KIRO 0009: online bill payments through each shop's OWN Razorpay account (15 Dec 2026).
-- Why each shop's own account: if KIRO collected customers' money into KIRO's account and paid shops later,
-- KIRO would be acting as a payment aggregator, which needs RBI authorisation. So money goes straight
-- from the customer to the shop's Razorpay account; KIRO only creates the payment link and checks it.
--
-- Rules:
--  * The shop's Razorpay Key Secret lives only in Supabase Vault (encrypted). No browser role can read it.
--  * Only the Edge Function (service_role) talks to Razorpay and changes payment rows.
--  * Shop staff can only READ their own shop's payment rows. Nothing the phone says marks a bill paid.
--  * A payment becomes 'paid' only when Razorpay itself reports the full amount captured.
-- Safe to run twice.

-- ---------- tables ----------
create table if not exists public.shop_payment_accounts (
  company_id   uuid primary key references public.companies(id) on delete cascade,
  provider     text not null default 'razorpay' check (provider = 'razorpay'),
  key_id       text not null check (key_id ~ '^rzp_(test|live)_[A-Za-z0-9]{8,32}$'),
  mode         text not null check (mode in ('test','live')),
  secret_id    uuid not null,
  connected_by uuid not null,
  connected_at timestamptz not null default now(),
  check ((mode = 'live') = (key_id like 'rzp_live_%'))
);
alter table public.shop_payment_accounts enable row level security;

create table if not exists public.online_payments (
  id                 uuid primary key default gen_random_uuid(),
  company_id         uuid not null references public.companies(id) on delete cascade,
  provider           text not null default 'razorpay' check (provider = 'razorpay'),
  mode               text not null check (mode in ('test','live')),
  bill_ref           text not null check (char_length(bill_ref) between 1 and 64),
  invoice_no         text check (char_length(invoice_no) <= 40),
  amount_paise       bigint not null check (amount_paise between 100 and 50000000),
  currency           text not null default 'INR' check (currency = 'INR'),
  status             text not null default 'creating'
                     check (status in ('creating','created','paid','cancelled','expired','failed')),
  gateway_link_id    text unique check (gateway_link_id ~ '^plink_[A-Za-z0-9]{6,40}$'),
  short_url          text check (short_url ~ '^https://[A-Za-z0-9.-]+/[A-Za-z0-9/_-]{1,80}$'),
  gateway_payment_id text unique check (gateway_payment_id ~ '^pay_[A-Za-z0-9]{6,40}$'),
  method             text check (method in ('upi','card','netbanking','wallet','emi','bank_transfer','other')),
  fail_reason        text check (char_length(fail_reason) <= 200),
  created_by         uuid not null,
  created_at         timestamptz not null default now(),
  updated_at         timestamptz not null default now(),
  paid_at            timestamptz,
  check ((status = 'paid') = (gateway_payment_id is not null and paid_at is not null))
);
create index if not exists online_payments_company_time on public.online_payments (company_id, created_at desc);
create index if not exists online_payments_company_bill on public.online_payments (company_id, bill_ref);
alter table public.online_payments enable row level security;

-- ---------- who can read what ----------
revoke all on public.shop_payment_accounts from anon, authenticated;
revoke all on public.online_payments from anon, authenticated;
-- secret_id is not granted: staff see that the shop is connected, never where the secret is.
grant select (company_id, provider, key_id, mode, connected_at) on public.shop_payment_accounts to authenticated;
grant select on public.online_payments to authenticated;

drop policy if exists spa_member_read on public.shop_payment_accounts;
create policy spa_member_read on public.shop_payment_accounts for select to authenticated
  using (company_id in (select public.my_company_ids()));
drop policy if exists op_member_read on public.online_payments;
create policy op_member_read on public.online_payments for select to authenticated
  using (company_id in (select public.my_company_ids()));

-- ---------- server-only functions (called by the Edge Function as service_role) ----------
-- Role of a user in a shop, only if active.
create or replace function public.pay_role(p_company uuid, p_user uuid)
returns text language sql stable security definer set search_path = public, pg_temp as $$
  select role from public.staff where company_id = p_company and user_id = p_user and active limit 1
$$;

create or replace function public.pay_save_keys(p_company uuid, p_user uuid, p_key_id text, p_secret text)
returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v_old uuid; v_new uuid; v_mode text;
begin
  if public.pay_role(p_company, p_user) is distinct from 'owner' then
    raise exception 'not_allowed: only the owner can connect Razorpay' using errcode = '42501';
  end if;
  if p_key_id !~ '^rzp_(test|live)_[A-Za-z0-9]{8,32}$' then raise exception 'invalid_input: Key ID looks wrong' using errcode = '22023'; end if;
  if p_secret is null or p_secret !~ '^[A-Za-z0-9]{16,64}$' then raise exception 'invalid_input: Key Secret looks wrong' using errcode = '22023'; end if;
  v_mode := case when p_key_id like 'rzp_live_%' then 'live' else 'test' end;
  select secret_id into v_old from public.shop_payment_accounts where company_id = p_company for update;
  if v_old is not null and exists (select 1 from vault.secrets where id = v_old) then
    perform vault.update_secret(v_old, p_secret);
    v_new := v_old;
  else
    v_new := vault.create_secret(p_secret, 'kiro_razorpay_' || p_company::text || '_' || extract(epoch from clock_timestamp())::bigint,
                                 'Razorpay key secret for one KIRO shop');
  end if;
  insert into public.shop_payment_accounts (company_id, key_id, mode, secret_id, connected_by)
  values (p_company, p_key_id, v_mode, v_new, p_user)
  on conflict (company_id) do update set key_id = excluded.key_id, mode = excluded.mode, secret_id = excluded.secret_id,
    connected_by = excluded.connected_by, connected_at = now();
  insert into public.audit_log (company_id, actor_user_id, action, detail)
  values (p_company, p_user, 'Razorpay connected', v_mode || ' mode, key ' || left(p_key_id, 9) || '…' || right(p_key_id, 4));
  return jsonb_build_object('key_id', p_key_id, 'mode', v_mode);
end $$;

create or replace function public.pay_remove_keys(p_company uuid, p_user uuid)
returns void language plpgsql security definer set search_path = public, pg_temp as $$
declare v_sid uuid;
begin
  if public.pay_role(p_company, p_user) is distinct from 'owner' then
    raise exception 'not_allowed: only the owner can disconnect Razorpay' using errcode = '42501';
  end if;
  delete from public.shop_payment_accounts where company_id = p_company returning secret_id into v_sid;
  if v_sid is not null then
    delete from vault.secrets where id = v_sid;
    insert into public.audit_log (company_id, actor_user_id, action, detail) values (p_company, p_user, 'Razorpay disconnected', '');
  end if;
end $$;

-- Keys for one call to Razorpay. Owner, manager and cashier may take payments; captains and kitchen may not.
create or replace function public.pay_keys_for(p_company uuid, p_user uuid)
returns table (key_id text, key_secret text, mode text) language plpgsql stable security definer set search_path = public, pg_temp as $$
begin
  if coalesce(public.pay_role(p_company, p_user), '') not in ('owner','manager','cashier') then
    raise exception 'not_allowed: you cannot take payments for this shop' using errcode = '42501';
  end if;
  return query select a.key_id, d.decrypted_secret::text, a.mode
    from public.shop_payment_accounts a join vault.decrypted_secrets d on d.id = a.secret_id
    where a.company_id = p_company;
end $$;

create or replace function public.pay_begin(p_company uuid, p_user uuid, p_bill_ref text, p_invoice text, p_amount bigint, p_mode text)
returns uuid language plpgsql security definer set search_path = public, pg_temp as $$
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
  -- Stops a stuck button or a script from creating hundreds of links.
  if (select count(*) from public.online_payments where company_id = p_company and created_at > now() - interval '10 minutes') >= 60 then
    raise exception 'too_many: too many payment links in 10 minutes, wait a little' using errcode = '54000';
  end if;
  insert into public.online_payments (company_id, mode, bill_ref, invoice_no, amount_paise, created_by)
  values (p_company, p_mode, p_bill_ref, nullif(btrim(p_invoice), ''), p_amount, p_user) returning id into v_id;
  return v_id;
end $$;

create or replace function public.pay_link_created(p_id uuid, p_link text, p_url text)
returns void language plpgsql security definer set search_path = public, pg_temp as $$
begin
  update public.online_payments set status = 'created', gateway_link_id = p_link, short_url = p_url, updated_at = now()
   where id = p_id and status = 'creating';
  if not found then raise exception 'bad_state' using errcode = '55000'; end if;
end $$;

-- The only way a payment changes state. 'paid' needs Razorpay's payment id and the exact amount; paid is final.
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
    update public.online_payments set status = 'paid', gateway_payment_id = p_payment,
      method = case when p_method in ('upi','card','netbanking','wallet','emi','bank_transfer') then p_method else 'other' end,
      paid_at = now(), updated_at = now() where id = p_id;
    insert into public.audit_log (company_id, actor_user_id, action, detail)
    values (r.company_id, r.created_by, 'Online payment received',
            'Razorpay ' || r.mode || ', ₹' || to_char(r.amount_paise / 100.0, 'FM99999990.00') || ', bill ' || coalesce(r.invoice_no, r.bill_ref) || ', ' || p_payment);
  elsif p_status in ('cancelled','expired','failed') then
    update public.online_payments set status = p_status, fail_reason = left(p_reason, 200), updated_at = now() where id = p_id;
  else
    raise exception 'invalid_input: status' using errcode = '22023';
  end if;
  return p_status;
end $$;

-- A payment row for a user who belongs to its shop.
create or replace function public.pay_get(p_id uuid, p_user uuid)
returns setof public.online_payments language sql stable security definer set search_path = public, pg_temp as $$
  select o.* from public.online_payments o
   where o.id = p_id and public.pay_role(o.company_id, p_user) in ('owner','manager','cashier')
$$;

-- Lock all of these to the server. PUBLIC gets execute by default, so take it away explicitly.
do $$ declare f text; begin
  foreach f in array array[
    'public.pay_role(uuid,uuid)', 'public.pay_save_keys(uuid,uuid,text,text)', 'public.pay_remove_keys(uuid,uuid)',
    'public.pay_keys_for(uuid,uuid)', 'public.pay_begin(uuid,uuid,text,text,bigint,text)', 'public.pay_link_created(uuid,text,text)',
    'public.pay_mark(uuid,text,text,text,bigint,text)', 'public.pay_get(uuid,uuid)'] loop
    execute 'revoke all on function ' || f || ' from public, anon, authenticated';
    execute 'grant execute on function ' || f || ' to service_role';
  end loop;
end $$;

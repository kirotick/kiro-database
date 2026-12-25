-- 0020_table_qr_ordering.sql  (KIRO, 25 Dec 2026)
-- Table QR ordering (owner request 25 Dec 2026). Each table has its own QR. A customer scans it, sees the shop's menu
-- on their phone and orders. Each shop picks one way:
--   'staff'     : the order appears on the shop's devices; staff taps Accept, the KOT goes to the kitchen, the
--                 customer pays at the counter. (Default.)
--   'pay_first' : the customer pays online first through the shop's own payment account (Razorpay, PhonePe or Paytm);
--                 once the gateway confirms, the KOT goes straight to the kitchen with no staff step ("Direct KOT").
-- Design:
--   * The shop's devices keep the menu and bills (offline-first). A manager publishes the menu, tax settings and table
--     list here; customers only ever see that published copy.
--   * Customers never touch these tables. Everything goes through the Edge Function "table" (service role), which
--     prices every line from the published menu with the same bill engine the app uses. Prices from the phone are ignored.
--   * Each table's QR holds a random 20-sign token (32^20 = 2^100). A manager can replace one (the old QR stops).
--   * A customer sees only their own order, with a key their phone keeps (only its SHA-256 is stored).
--   * Two shop devices cannot both take one order: taking is one atomic update; the loser gets ok=false.
--   * Rate limits: 15 orders per table per 10 minutes, 300 per shop per hour.
--   * A pay-first order waits 30 minutes for payment, then expires. Paid is final; a paid order cannot be rejected
--     (the shop serves it or refunds it in the gateway's dashboard).
-- Needs 0009/0015/0017 (online payments) and 0018. Safe to run twice.

-- ---------- what a shop publishes ----------
create table if not exists public.qr_shops (
  company_id   uuid primary key references public.companies(id) on delete cascade,
  enabled      boolean not null default false,
  mode         text not null default 'staff' check (mode in ('staff','pay_first')),
  menu         jsonb not null default '{}'::jsonb,
  version      integer not null default 0,
  published_at timestamptz,
  published_by uuid
);
alter table public.qr_shops enable row level security;
revoke all on table public.qr_shops from public, anon, authenticated;

create table if not exists public.qr_tables (
  id         uuid primary key default gen_random_uuid(),
  company_id uuid not null references public.companies(id) on delete cascade,
  table_id   text not null check (table_id ~ '^[A-Za-z0-9_-]{1,64}$'),
  name       text not null check (char_length(btrim(name)) between 1 and 40),
  area       text not null default '' check (char_length(area) <= 40),
  token      text not null unique check (token ~ '^[2-9A-HJ-NP-Z]{20}$'),
  active     boolean not null default true,
  created_at timestamptz not null default now(),
  unique (company_id, table_id)
);
alter table public.qr_tables enable row level security;
revoke all on table public.qr_tables from public, anon, authenticated;

-- ---------- customers' orders ----------
create table if not exists public.guest_orders (
  id            uuid primary key default gen_random_uuid(),
  company_id    uuid not null references public.companies(id) on delete cascade,
  qr_table_id   uuid not null references public.qr_tables(id) on delete cascade,
  table_id      text not null,
  table_name    text not null,
  lines         jsonb not null check (jsonb_typeof(lines) = 'array' and jsonb_array_length(lines) between 1 and 50),
  total_paise   bigint not null check (total_paise between 100 and 50000000),
  mode          text not null check (mode in ('staff','pay_first')),
  status        text not null check (status in ('awaiting_payment','placed','paid','accepted','rejected','expired')),
  note          text not null default '' check (char_length(note) <= 200),
  idem          text not null check (idem ~ '^[A-Za-z0-9_-]{8,64}$'),
  key_hash      text not null check (key_hash ~ '^[0-9a-f]{64}$'),
  payment_id    uuid references public.online_payments(id),
  reject_reason text check (char_length(reject_reason) <= 200),
  created_at    timestamptz not null default now(),
  decided_at    timestamptz,
  decided_by    uuid,
  unique (company_id, idem),
  check ((status = 'paid') <= (payment_id is not null))
);
create index if not exists guest_orders_inbox on public.guest_orders (company_id, status, created_at);
create index if not exists guest_orders_table_time on public.guest_orders (qr_table_id, created_at);
alter table public.guest_orders enable row level security;
revoke all on table public.guest_orders from public, anon, authenticated;

-- A guest payment belongs to a guest order instead of a staff member.
alter table public.online_payments alter column created_by drop not null;
alter table public.online_payments add column if not exists guest_order_id uuid references public.guest_orders(id) on delete set null;
do $$ begin
  if not exists (select 1 from pg_constraint where conname = 'op_who') then
    alter table public.online_payments add constraint op_who check (created_by is not null or guest_order_id is not null);
  end if;
end $$;

-- ---------- helpers ----------
create or replace function public.qr_new_token() returns text
language plpgsql volatile security definer set search_path = public, extensions, pg_temp as $$
declare b bytea; s text;
begin
  loop
    b := gen_random_bytes(20); s := '';
    for i in 0..19 loop s := s || substr('23456789ABCDEFGHJKLMNPQRSTUVWXYZ', (get_byte(b, i) % 32) + 1, 1); end loop;
    exit when not exists (select 1 from public.qr_tables where token = s);
  end loop;
  return s;
end $$;
revoke all on function public.qr_new_token() from public, anon, authenticated;

-- Pay-first orders left unpaid for 30 minutes expire (run lazily by the functions below).
create or replace function public.qr_expire(p_company uuid) returns void
language sql volatile security definer set search_path = public, pg_temp as $$
  update public.guest_orders set status = 'expired', decided_at = now()
   where company_id = p_company and status = 'awaiting_payment' and created_at < now() - interval '30 minutes'
$$;
revoke all on function public.qr_expire(uuid) from public, anon, authenticated;

-- The menu a manager publishes: checked strictly, because customers' prices come from it.
create or replace function public.qr_check_menu(p jsonb) returns void
language plpgsql immutable set search_path = public, pg_temp as $$
declare it jsonb; v jsonb; c jsonb; n int := 0;
begin
  if jsonb_typeof(p) <> 'object' or jsonb_typeof(p -> 'items') <> 'array' or jsonb_typeof(p -> 'cats') <> 'array' or jsonb_typeof(p -> 'ctx') <> 'object' then
    raise exception 'invalid_input: menu' using errcode = '22023';
  end if;
  if jsonb_array_length(p -> 'items') > 1500 or jsonb_array_length(p -> 'cats') > 200 then raise exception 'invalid_input: menu is too big' using errcode = '22023'; end if;
  if (p -> 'ctx' ->> 'regime') not in ('regular','composition','none') then raise exception 'invalid_input: tax scheme' using errcode = '22023'; end if;
  for it in select * from jsonb_array_elements(p -> 'items') loop
    n := n + 1;
    if coalesce(it ->> 'id', '') !~ '^[A-Za-z0-9_-]{1,64}$' or char_length(coalesce(it ->> 'name', '')) not between 1 and 80
       or jsonb_typeof(it -> 'pricePaise') <> 'number' or (it ->> 'pricePaise') !~ '^[0-9]{1,9}$' or (it ->> 'pricePaise')::bigint > 10000000
       or jsonb_typeof(coalesce(it -> 'tax', '[]')) <> 'array' or jsonb_typeof(coalesce(it -> 'variants', '[]')) <> 'array' then
      raise exception 'invalid_input: menu item %', n using errcode = '22023';
    end if;
    for c in select * from jsonb_array_elements(coalesce(it -> 'tax', '[]')) loop
      if (c ->> 'code') not in ('CGST','SGST','IGST','VAT','CESS') or coalesce(c ->> 'bp', '') !~ '^[0-9]{1,5}$' or (c ->> 'bp')::int > 10000 then
        raise exception 'invalid_input: tax on menu item %', n using errcode = '22023';
      end if;
    end loop;
    for v in select * from jsonb_array_elements(coalesce(it -> 'variants', '[]')) loop
      if char_length(coalesce(v ->> 'name', '')) not between 1 and 40 or coalesce(v ->> 'pricePaise', '') !~ '^[0-9]{1,9}$' or (v ->> 'pricePaise')::bigint > 10000000 then
        raise exception 'invalid_input: size on menu item %', n using errcode = '22023';
      end if;
    end loop;
  end loop;
end $$;

-- ---------- shop side (signed-in staff) ----------
-- Owner or manager publishes the menu and tables, and turns QR ordering on or off. Returns every table with its token.
create or replace function public.qr_publish(p_company uuid, p_enabled boolean, p_mode text, p_menu jsonb, p_tables jsonb)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare r text := public.my_role_in(p_company); t jsonb; n int := 0; v_ids text[] := '{}';
begin
  if coalesce(r, '') not in ('owner','manager') then raise exception 'not_allowed: only the owner or a manager can publish the QR menu' using errcode = '42501'; end if;
  if not public.company_active(p_company) then raise exception 'plan_ended: this shop''s plan has ended' using errcode = '42501'; end if;
  if p_mode not in ('staff','pay_first') then raise exception 'invalid_input: mode' using errcode = '22023'; end if;
  if p_enabled and p_mode = 'pay_first' and not exists (select 1 from public.shop_payment_accounts where company_id = p_company) then
    raise exception 'invalid_input: connect an online payment account first (Settings, Business, Online payments)' using errcode = '22023';
  end if;
  perform public.qr_check_menu(p_menu);
  if jsonb_typeof(p_tables) <> 'array' or jsonb_array_length(p_tables) > 300 then raise exception 'invalid_input: tables' using errcode = '22023'; end if;
  for t in select * from jsonb_array_elements(p_tables) loop
    n := n + 1;
    if coalesce(t ->> 'tableId', '') !~ '^[A-Za-z0-9_-]{1,64}$' or char_length(btrim(coalesce(t ->> 'name', ''))) not between 1 and 40 then
      raise exception 'invalid_input: table %', n using errcode = '22023';
    end if;
    v_ids := v_ids || (t ->> 'tableId');
    insert into public.qr_tables (company_id, table_id, name, area, token)
    values (p_company, t ->> 'tableId', btrim(t ->> 'name'), left(coalesce(t ->> 'area', ''), 40), public.qr_new_token())
    on conflict (company_id, table_id) do update set name = excluded.name, area = excluded.area, active = true;
  end loop;
  update public.qr_tables set active = false where company_id = p_company and not (table_id = any (v_ids));
  insert into public.qr_shops (company_id, enabled, mode, menu, version, published_at, published_by)
  values (p_company, p_enabled, p_mode, p_menu, 1, now(), auth.uid())
  on conflict (company_id) do update set enabled = excluded.enabled, mode = excluded.mode, menu = excluded.menu,
    version = public.qr_shops.version + 1, published_at = now(), published_by = auth.uid();
  return public.qr_tables_list(p_company);
end $$;

create or replace function public.qr_tables_list(p_company uuid)
returns jsonb language plpgsql stable security definer set search_path = public, pg_temp as $$
begin
  if coalesce(public.my_role_in(p_company), '') not in ('owner','manager') then raise exception 'not_allowed: only the owner or a manager' using errcode = '42501'; end if;
  return jsonb_build_object(
    'enabled', coalesce((select enabled from public.qr_shops where company_id = p_company), false),
    'mode', coalesce((select mode from public.qr_shops where company_id = p_company), 'staff'),
    'version', coalesce((select version from public.qr_shops where company_id = p_company), 0),
    'tables', coalesce((select jsonb_agg(jsonb_build_object('tableId', table_id, 'name', name, 'area', area, 'token', token) order by area, name)
                          from public.qr_tables where company_id = p_company and active), '[]'::jsonb));
end $$;

-- New QR for one table: the old printed QR stops working at once.
create or replace function public.qr_rotate(p_company uuid, p_table_id text)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
begin
  if coalesce(public.my_role_in(p_company), '') not in ('owner','manager') then raise exception 'not_allowed: only the owner or a manager' using errcode = '42501'; end if;
  update public.qr_tables set token = public.qr_new_token() where company_id = p_company and table_id = p_table_id and active;
  if not found then raise exception 'invalid_input: table not found' using errcode = '22023'; end if;
  return public.qr_tables_list(p_company);
end $$;

-- What the shop's devices should act on now: staff-mode orders to accept, and paid orders to send to the kitchen.
create or replace function public.qr_inbox(p_company uuid)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
begin
  if public.my_role_in(p_company) is null then raise exception 'not_allowed' using errcode = '42501'; end if;
  perform public.qr_expire(p_company);
  return coalesce((select jsonb_agg(jsonb_build_object('id', g.id, 'tableId', g.table_id, 'tableName', g.table_name, 'lines', g.lines,
      'totalPaise', g.total_paise, 'mode', g.mode, 'status', g.status, 'note', g.note, 'createdAt', g.created_at,
      'payment', case when p.id is null then null else jsonb_build_object('id', p.id, 'provider', p.provider, 'gatewayId',
        coalesce(p.gateway_payment_id, p.gateway_txn_id), 'method', p.method, 'mode', p.mode, 'amountPaise', p.amount_paise) end)
      order by g.created_at)
    from public.guest_orders g left join public.online_payments p on p.id = g.payment_id
   where g.company_id = p_company and g.status in ('placed','paid')), '[]'::jsonb);
end $$;

-- Take one order onto this device (Accept, or a paid order sent to the kitchen). Only one device can win.
create or replace function public.qr_take(p_id uuid)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare g public.guest_orders; r text;
begin
  select * into g from public.guest_orders where id = p_id;
  if not found then raise exception 'invalid_input: order not found' using errcode = '22023'; end if;
  r := public.my_role_in(g.company_id);
  if r is null then raise exception 'not_allowed' using errcode = '42501'; end if;
  if g.status = 'placed' and r = 'kitchen' then raise exception 'not_allowed: the kitchen cannot accept orders' using errcode = '42501'; end if;
  update public.guest_orders set status = 'accepted', decided_at = now(), decided_by = auth.uid()
   where id = p_id and status in ('placed','paid') returning * into g;
  if not found then return jsonb_build_object('ok', false, 'status', (select status from public.guest_orders where id = p_id)); end if;
  return jsonb_build_object('ok', true, 'id', g.id);
end $$;

-- Reject an order that is not paid (out of stock, wrong table...). Paid orders cannot be rejected here.
create or replace function public.qr_reject(p_id uuid, p_reason text)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare g public.guest_orders; r text;
begin
  select * into g from public.guest_orders where id = p_id;
  if not found then raise exception 'invalid_input: order not found' using errcode = '22023'; end if;
  r := public.my_role_in(g.company_id);
  if coalesce(r, '') not in ('owner','manager','cashier','waiter') then raise exception 'not_allowed' using errcode = '42501'; end if;
  if char_length(btrim(coalesce(p_reason, ''))) not between 2 and 200 then raise exception 'invalid_input: give a short reason' using errcode = '22023'; end if;
  update public.guest_orders set status = 'rejected', reject_reason = btrim(p_reason), decided_at = now(), decided_by = auth.uid()
   where id = p_id and status in ('placed','awaiting_payment');
  if not found then
    if g.status = 'paid' then raise exception 'not_allowed: this order is already paid. Serve it, or refund it in your payment dashboard' using errcode = '42501'; end if;
    return jsonb_build_object('ok', false, 'status', g.status);
  end if;
  return jsonb_build_object('ok', true);
end $$;

-- ---------- customer side (Edge Function "table" only, service role) ----------
create or replace function public.qr_lookup(p_token text)
returns jsonb language plpgsql stable security definer set search_path = public, pg_temp as $$
declare t public.qr_tables; s public.qr_shops; c public.companies; v_provider text;
begin
  if coalesce(p_token, '') !~ '^[2-9A-HJ-NP-Z]{20}$' then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  select * into t from public.qr_tables where token = p_token and active;
  if not found then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  select * into s from public.qr_shops where company_id = t.company_id;
  select * into c from public.companies where id = t.company_id;
  if s.company_id is null or not s.enabled or not public.company_active(t.company_id) then return jsonb_build_object('ok', false, 'error', 'off', 'shop', c.name); end if;
  select provider into v_provider from public.shop_payment_accounts where company_id = t.company_id;
  return jsonb_build_object('ok', true, 'company_id', t.company_id, 'shop', c.name, 'qr_table_id', t.id, 'table_id', t.table_id,
    'table', t.name, 'area', t.area, 'mode', s.mode, 'menu', s.menu, 'provider', v_provider);
end $$;

create or replace function public.qr_place(p_token text, p_lines jsonb, p_total bigint, p_note text, p_idem text, p_key_hash text)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare t public.qr_tables; s public.qr_shops; g public.guest_orders; n int;
begin
  select * into t from public.qr_tables where token = p_token and active;
  if not found then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  select * into s from public.qr_shops where company_id = t.company_id;
  if s.company_id is null or not s.enabled or not public.company_active(t.company_id) then return jsonb_build_object('ok', false, 'error', 'off'); end if;
  -- Same send twice (weak network): the first order comes back.
  select * into g from public.guest_orders where company_id = t.company_id and idem = p_idem;
  if found then
    if g.key_hash <> p_key_hash then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
    return jsonb_build_object('ok', true, 'id', g.id, 'status', g.status, 'total_paise', g.total_paise, 'mode', g.mode, 'again', true);
  end if;
  select count(*) into n from public.guest_orders where qr_table_id = t.id and created_at > now() - interval '10 minutes';
  if n >= 15 then return jsonb_build_object('ok', false, 'error', 'too_many'); end if;
  select count(*) into n from public.guest_orders where company_id = t.company_id and created_at > now() - interval '1 hour';
  if n >= 300 then return jsonb_build_object('ok', false, 'error', 'too_many'); end if;
  insert into public.guest_orders (company_id, qr_table_id, table_id, table_name, lines, total_paise, mode, status, note, idem, key_hash)
  values (t.company_id, t.id, t.table_id, t.name, p_lines, p_total, s.mode,
          case when s.mode = 'pay_first' then 'awaiting_payment' else 'placed' end, left(btrim(coalesce(p_note, '')), 200), p_idem, p_key_hash)
  returning * into g;
  return jsonb_build_object('ok', true, 'id', g.id, 'status', g.status, 'total_paise', g.total_paise, 'mode', g.mode);
end $$;

-- Start (or reuse) the online payment for a pay-first order, on the shop's own gateway account.
create or replace function public.qr_pay_begin(p_order uuid, p_key_hash text)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare g public.guest_orders; a public.shop_payment_accounts; p public.online_payments; v_id uuid := gen_random_uuid();
begin
  select * into g from public.guest_orders where id = p_order for update;
  if not found or g.key_hash <> p_key_hash then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  perform public.qr_expire(g.company_id);
  select * into g from public.guest_orders where id = p_order;
  if g.status <> 'awaiting_payment' then return jsonb_build_object('ok', false, 'error', 'state', 'status', g.status); end if;
  if g.payment_id is not null then
    select * into p from public.online_payments where id = g.payment_id;
    if p.status in ('creating','created') and (p.expires_at is null or p.expires_at > now() + interval '1 minute') and p.created_at > now() - interval '25 minutes' then
      return jsonb_build_object('ok', true, 'payment_id', p.id, 'provider', p.provider, 'merchant_order_id', p.merchant_order_id,
        'amount', p.amount_paise, 'status', p.status, 'reuse', true, 'company_id', g.company_id);
    end if;
  end if;
  select * into a from public.shop_payment_accounts where company_id = g.company_id;
  if not found then return jsonb_build_object('ok', false, 'error', 'no_gateway'); end if;
  insert into public.online_payments (id, company_id, provider, mode, bill_ref, invoice_no, amount_paise, created_by, guest_order_id,
    merchant_order_id, expires_at, next_check_at)
  values (v_id, g.company_id, a.provider, a.mode, 'QR' || replace(left(g.id::text, 8), '-', ''), left('Table ' || g.table_name, 40), g.total_paise, null, g.id,
    case when a.provider in ('phonepe','paytm') then 'KIRO' || replace(v_id::text, '-', '') end,
    case when a.provider = 'phonepe' then now() + interval '15 minutes' when a.provider = 'paytm' then now() + interval '10 minutes' end,
    case when a.provider in ('phonepe','paytm') then now() + interval '20 seconds' end);
  update public.guest_orders set payment_id = v_id where id = g.id;
  return jsonb_build_object('ok', true, 'payment_id', v_id, 'provider', a.provider, 'merchant_order_id',
    case when a.provider in ('phonepe','paytm') then 'KIRO' || replace(v_id::text, '-', '') end, 'amount', g.total_paise, 'status', 'creating',
    'company_id', g.company_id);
end $$;

create or replace function public.qr_guest_status(p_order uuid, p_key_hash text)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare g public.guest_orders; p public.online_payments;
begin
  select * into g from public.guest_orders where id = p_order;
  if not found or g.key_hash <> p_key_hash then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  perform public.qr_expire(g.company_id);
  select * into g from public.guest_orders where id = p_order;
  if g.payment_id is not null then select * into p from public.online_payments where id = g.payment_id; end if;
  return jsonb_build_object('ok', true, 'id', g.id, 'status', g.status, 'mode', g.mode, 'table', g.table_name, 'total_paise', g.total_paise,
    'lines', g.lines, 'reject_reason', g.reject_reason, 'created_at', g.created_at,
    'payment', case when p.id is null then null else jsonb_build_object('id', p.id, 'provider', p.provider, 'status', p.status,
      'url', coalesce(p.checkout_url, p.short_url), 'upi', p.qr_data) end);
end $$;

-- Gateway keys for a guest payment (server only). Razorpay's own lookup needs a staff member, so this one is separate.
create or replace function public.qr_keys_for(p_company uuid)
returns table (provider text, key_id text, key_secret text, mode text) language sql stable security definer set search_path = public, pg_temp as $$
  select a.provider, a.key_id, d.decrypted_secret::text, a.mode
    from public.shop_payment_accounts a join vault.decrypted_secrets d on d.id = a.secret_id
   where a.company_id = p_company
$$;

-- When the gateway confirms a guest payment, the order becomes 'paid' and the shop's devices send the KOT.
create or replace function public.tg_guest_paid() returns trigger
language plpgsql security definer set search_path = public, pg_temp as $$
begin
  if new.guest_order_id is not null and new.status = 'paid' and old.status is distinct from 'paid' then
    update public.guest_orders set status = 'paid'
     where id = new.guest_order_id and payment_id = new.id and status in ('awaiting_payment','expired')
       and total_paise = new.amount_paise;
  end if;
  return new;
end $$;
revoke all on function public.tg_guest_paid() from public, anon, authenticated;
drop trigger if exists online_payments_guest_paid on public.online_payments;
create trigger online_payments_guest_paid after update of status on public.online_payments
  for each row execute function public.tg_guest_paid();

-- ---------- who may call what ----------
revoke all on function public.qr_check_menu(jsonb) from public, anon, authenticated;
revoke all on function public.qr_publish(uuid, boolean, text, jsonb, jsonb) from public, anon;
revoke all on function public.qr_tables_list(uuid) from public, anon;
revoke all on function public.qr_rotate(uuid, text) from public, anon;
revoke all on function public.qr_inbox(uuid) from public, anon;
revoke all on function public.qr_take(uuid) from public, anon;
revoke all on function public.qr_reject(uuid, text) from public, anon;
grant execute on function public.qr_publish(uuid, boolean, text, jsonb, jsonb) to authenticated;
grant execute on function public.qr_tables_list(uuid) to authenticated;
grant execute on function public.qr_rotate(uuid, text) to authenticated;
grant execute on function public.qr_inbox(uuid) to authenticated;
grant execute on function public.qr_take(uuid) to authenticated;
grant execute on function public.qr_reject(uuid, text) to authenticated;
revoke all on function public.qr_lookup(text) from public, anon, authenticated;
revoke all on function public.qr_place(text, jsonb, bigint, text, text, text) from public, anon, authenticated;
revoke all on function public.qr_pay_begin(uuid, text) from public, anon, authenticated;
revoke all on function public.qr_guest_status(uuid, text) from public, anon, authenticated;
revoke all on function public.qr_keys_for(uuid) from public, anon, authenticated;
grant execute on function public.qr_lookup(text) to service_role;
grant execute on function public.qr_place(text, jsonb, bigint, text, text, text) to service_role;
grant execute on function public.qr_pay_begin(uuid, text) to service_role;
grant execute on function public.qr_guest_status(uuid, text) to service_role;
grant execute on function public.qr_keys_for(uuid) to service_role;

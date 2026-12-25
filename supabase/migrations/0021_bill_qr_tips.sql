-- 0021_bill_qr_tips.sql  (KIRO, 25 Dec 2026)
-- Open-amount UPI QR on each bill, with tips to the captain and live short-payment alerts (owner decision 25 Dec 2026:
-- build it with Razorpay, because PhonePe's per-bill QR must carry the amount and its open-amount QR is one per shop).
--   * Each printed bill gets its own Razorpay UPI QR (multiple_use, fixed_amount false): the customer may pay any amount,
--     in one or more payments.
--   * Paid >= bill: the bill is paid; anything above the bill is a TIP for the captain who served the table
--     (kept apart from sales: a voluntary tip is not part of the GST invoice; confirm with your accountant).
--   * 0 < paid < bill: "partly paid", the same QR stays open for the rest, and the captain's screen shows the
--     shortfall in red.
--   * Every Razorpay payment id is saved once (unique), so a payment seen twice is counted once.
--   * Rows are written only by the "razorpay" Edge Function (service role), after it checks the staff member.
-- Needs 0009 (Razorpay accounts). Safe to run twice.

create table if not exists public.bill_qrs (
  id            uuid primary key default gen_random_uuid(),
  company_id    uuid not null references public.companies(id) on delete cascade,
  bill_ref      text not null check (bill_ref ~ '^[A-Za-z0-9_-]{1,64}$'),
  invoice_no    text check (char_length(invoice_no) <= 40),
  table_name    text not null default '' check (char_length(table_name) <= 40),
  captain_id    text check (captain_id ~ '^[A-Za-z0-9_-]{1,64}$'),
  captain_name  text not null default '' check (char_length(captain_name) <= 60),
  bill_paise    bigint not null check (bill_paise between 100 and 50000000),
  mode          text not null check (mode in ('test','live')),
  status        text not null default 'creating' check (status in ('creating','open','partly_paid','paid','closed','failed')),
  gateway_qr_id text unique check (gateway_qr_id ~ '^qr_[A-Za-z0-9]{6,40}$'),
  image_url     text check (char_length(image_url) <= 300),
  paid_paise    bigint not null default 0 check (paid_paise >= 0),
  tip_paise     bigint not null default 0 check (tip_paise >= 0),
  created_by    uuid not null,
  created_at    timestamptz not null default now(),
  updated_at    timestamptz not null default now(),
  paid_at       timestamptz,
  closed_at     timestamptz,
  close_reason  text check (char_length(close_reason) <= 200),
  next_check_at timestamptz not null default now(),
  checks        integer not null default 0
);
create unique index if not exists bill_qrs_one_live_per_bill on public.bill_qrs (company_id, bill_ref) where status in ('creating','open','partly_paid');
create index if not exists bill_qrs_monitor on public.bill_qrs (company_id, updated_at);
alter table public.bill_qrs enable row level security;
revoke all on table public.bill_qrs from public, anon, authenticated;

create table if not exists public.bill_qr_payments (
  id                 uuid primary key default gen_random_uuid(),
  company_id         uuid not null references public.companies(id) on delete cascade,
  bill_qr_id         uuid not null references public.bill_qrs(id) on delete cascade,
  gateway_payment_id text not null unique check (gateway_payment_id ~ '^pay_[A-Za-z0-9]{6,40}$'),
  amount_paise       bigint not null check (amount_paise > 0),
  method             text check (char_length(method) <= 20),
  paid_at            timestamptz,
  recorded_at        timestamptz not null default now()
);
create index if not exists bill_qr_payments_qr on public.bill_qr_payments (bill_qr_id);
alter table public.bill_qr_payments enable row level security;
revoke all on table public.bill_qr_payments from public, anon, authenticated;

create table if not exists public.captain_tips (
  id           uuid primary key default gen_random_uuid(),
  company_id   uuid not null references public.companies(id) on delete cascade,
  bill_qr_id   uuid not null unique references public.bill_qrs(id) on delete cascade,
  captain_id   text,
  captain_name text not null default '',
  table_name   text not null default '',
  tip_paise    bigint not null check (tip_paise > 0),
  at           timestamptz not null default now()
);
create index if not exists captain_tips_by on public.captain_tips (company_id, at);
alter table public.captain_tips enable row level security;
revoke all on table public.captain_tips from public, anon, authenticated;

-- What the shop's screens see of one bill QR.
create or replace function public.bq_view(q public.bill_qrs) returns jsonb language sql stable set search_path = public, pg_temp as $$
  select jsonb_build_object('id', q.id, 'billRef', q.bill_ref, 'invoiceNo', q.invoice_no, 'table', q.table_name,
    'captainId', q.captain_id, 'captain', q.captain_name, 'billPaise', q.bill_paise, 'paidPaise', q.paid_paise,
    'duePaise', greatest(0, q.bill_paise - q.paid_paise), 'tipPaise', q.tip_paise, 'status', q.status, 'imageUrl', q.image_url,
    'mode', q.mode, 'createdAt', q.created_at, 'updatedAt', q.updated_at, 'paidAt', q.paid_at, 'closeReason', q.close_reason,
    'payments', coalesce((select jsonb_agg(jsonb_build_object('id', p.gateway_payment_id, 'amountPaise', p.amount_paise, 'method', p.method, 'at', p.paid_at) order by p.paid_at, p.recorded_at)
                            from public.bill_qr_payments p where p.bill_qr_id = q.id), '[]'::jsonb))
$$;
revoke all on function public.bq_view(public.bill_qrs) from public, anon, authenticated;

-- Start a QR for a bill (or reuse the open one). If the bill amount changed and nothing is paid yet, the old QR is
-- closed here and its Razorpay id returned so the function closes it at Razorpay too.
create or replace function public.bq_begin(p_company uuid, p_user uuid, p_bill_ref text, p_invoice text, p_table text,
  p_captain_id text, p_captain_name text, p_amount bigint, p_mode text)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare q public.bill_qrs; v_old text;
begin
  if coalesce(public.pay_role(p_company, p_user), '') not in ('owner','manager','cashier','waiter') then
    raise exception 'not_allowed: only the owner, a manager, a cashier or a captain can make a bill QR' using errcode = '42501';
  end if;
  if not public.company_active(p_company) then raise exception 'plan_ended' using errcode = '42501'; end if;
  if p_amount is null or p_amount < 100 or p_amount > 50000000 then raise exception 'invalid_input: amount' using errcode = '22023'; end if;
  select * into q from public.bill_qrs where company_id = p_company and bill_ref = p_bill_ref and status in ('creating','open','partly_paid') for update;
  if found then
    if q.paid_paise > 0 then
      if q.bill_paise = p_amount then return jsonb_build_object('reuse', true, 'qr', public.bq_view(q)); end if;
      raise exception 'invalid_input: this bill already has % paid on its QR. Finish it on the same QR, or close it first', q.paid_paise using errcode = '22023';
    end if;
    if q.bill_paise = p_amount and q.status = 'open' then return jsonb_build_object('reuse', true, 'qr', public.bq_view(q)); end if;
    v_old := q.gateway_qr_id;
    update public.bill_qrs set status = 'closed', closed_at = now(), updated_at = now(), close_reason = 'Bill changed; new QR made' where id = q.id;
  end if;
  insert into public.bill_qrs (company_id, bill_ref, invoice_no, table_name, captain_id, captain_name, bill_paise, mode, created_by)
  values (p_company, p_bill_ref, left(p_invoice, 40), left(coalesce(p_table, ''), 40),
          case when coalesce(p_captain_id, '') ~ '^[A-Za-z0-9_-]{1,64}$' then p_captain_id end, left(coalesce(p_captain_name, ''), 60), p_amount, p_mode, p_user)
  returning * into q;
  return jsonb_build_object('reuse', false, 'id', q.id, 'close_old', v_old);
end $$;

create or replace function public.bq_created(p_id uuid, p_qr text, p_image text) returns jsonb
language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare q public.bill_qrs;
begin
  update public.bill_qrs set gateway_qr_id = p_qr, image_url = left(p_image, 300), status = 'open', updated_at = now(), next_check_at = now() + interval '5 seconds'
   where id = p_id and status = 'creating' returning * into q;
  if not found then raise exception 'invalid_input: bill QR' using errcode = '22023'; end if;
  return public.bq_view(q);
end $$;

create or replace function public.bq_failed(p_id uuid, p_reason text) returns void
language sql volatile security definer set search_path = public, pg_temp as $$
  update public.bill_qrs set status = 'failed', close_reason = left(p_reason, 200), updated_at = now() where id = p_id and status = 'creating'
$$;

-- One payment seen at Razorpay (from polling or a webhook). Counted once per Razorpay payment id.
create or replace function public.bq_credit(p_id uuid, p_payment text, p_amount bigint, p_method text, p_paid_at timestamptz)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare q public.bill_qrs; v_paid bigint; v_tip bigint; v_new boolean := false; v_was text;
begin
  if coalesce(p_payment, '') !~ '^pay_[A-Za-z0-9]{6,40}$' or p_amount is null or p_amount <= 0 or p_amount > 100000000 then
    raise exception 'invalid_input: payment' using errcode = '22023';
  end if;
  select * into q from public.bill_qrs where id = p_id for update;
  if not found or q.gateway_qr_id is null then raise exception 'invalid_input: bill QR' using errcode = '22023'; end if;
  v_was := q.status;
  insert into public.bill_qr_payments (company_id, bill_qr_id, gateway_payment_id, amount_paise, method, paid_at)
  values (q.company_id, q.id, p_payment, p_amount, left(p_method, 20), p_paid_at)
  on conflict (gateway_payment_id) do nothing;
  if found then v_new := true; end if;
  select coalesce(sum(amount_paise), 0) into v_paid from public.bill_qr_payments where bill_qr_id = q.id;
  v_tip := greatest(0, v_paid - q.bill_paise);
  update public.bill_qrs set paid_paise = v_paid, tip_paise = v_tip, updated_at = case when v_new then now() else updated_at end,
    status = case when status = 'closed' then 'closed' when v_paid >= bill_paise then 'paid' else 'partly_paid' end,
    paid_at = case when v_paid >= bill_paise and paid_at is null then now() else paid_at end
   where id = q.id returning * into q;
  -- The tip goes to the captain once the bill is paid; if more money comes later the tip grows with it.
  if q.status = 'paid' and v_tip > 0 then
    insert into public.captain_tips (company_id, bill_qr_id, captain_id, captain_name, table_name, tip_paise)
    values (q.company_id, q.id, q.captain_id, q.captain_name, q.table_name, v_tip)
    on conflict (bill_qr_id) do update set tip_paise = excluded.tip_paise;
  end if;
  return jsonb_build_object('new', v_new, 'just_paid', v_was <> 'paid' and q.status = 'paid', 'qr', public.bq_view(q));
end $$;

-- Polling schedule per QR: every 5 s for 3 minutes, then 15 s until 20 minutes, then every minute.
create or replace function public.bq_take_check(p_id uuid) returns boolean
language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare q public.bill_qrs;
begin
  update public.bill_qrs set checks = checks + 1,
    next_check_at = now() + case when now() - created_at < interval '3 minutes' then interval '5 seconds'
                                  when now() - created_at < interval '20 minutes' then interval '15 seconds' else interval '60 seconds' end
   where id = p_id and status in ('open','partly_paid') and next_check_at <= now() returning * into q;
  return found;
end $$;

-- For the shop's screens (staff of that shop only, checked by the function with pay_role).
create or replace function public.bq_get(p_id uuid, p_user uuid) returns jsonb
language plpgsql stable security definer set search_path = public, pg_temp as $$
declare q public.bill_qrs;
begin
  select * into q from public.bill_qrs where id = p_id;
  if not found or public.pay_role(q.company_id, p_user) is null then return null; end if;
  return public.bq_view(q) || jsonb_build_object('company_id', q.company_id, 'gateway_qr_id', q.gateway_qr_id);
end $$;

-- Captain monitor: every bill QR that is still waiting, plus those finished in the last 12 hours, and today's tips.
create or replace function public.bq_monitor(p_company uuid, p_user uuid) returns jsonb
language plpgsql stable security definer set search_path = public, pg_temp as $$
begin
  if public.pay_role(p_company, p_user) is null then raise exception 'not_allowed' using errcode = '42501'; end if;
  return jsonb_build_object(
    'qrs', coalesce((select jsonb_agg(public.bq_view(q) order by q.created_at desc) from public.bill_qrs q
                      where q.company_id = p_company and (q.status in ('open','partly_paid') or (q.status in ('paid','closed') and q.updated_at > now() - interval '12 hours'))), '[]'::jsonb),
    'tips', coalesce((select jsonb_agg(jsonb_build_object('captainId', t.captain_id, 'captain', t.captain_name, 'table', t.table_name, 'tipPaise', t.tip_paise, 'at', t.at) order by t.at desc)
                       from public.captain_tips t where t.company_id = p_company and t.at > now() - interval '24 hours'), '[]'::jsonb));
end $$;

-- Close a QR by hand (the customer paid another way): owner or manager, with a reason. Paid money stays recorded.
create or replace function public.bq_close(p_id uuid, p_user uuid, p_reason text) returns jsonb
language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare q public.bill_qrs;
begin
  select * into q from public.bill_qrs where id = p_id for update;
  if not found then raise exception 'invalid_input: bill QR' using errcode = '22023'; end if;
  if coalesce(public.pay_role(q.company_id, p_user), '') not in ('owner','manager') then raise exception 'not_allowed: only the owner or a manager can close a bill QR' using errcode = '42501'; end if;
  if char_length(btrim(coalesce(p_reason, ''))) < 3 then raise exception 'invalid_input: give a short reason' using errcode = '22023'; end if;
  if q.status in ('closed','failed') then return public.bq_view(q) || jsonb_build_object('gateway_qr_id', null); end if;
  update public.bill_qrs set status = case when status = 'paid' then 'paid' else 'closed' end, closed_at = now(), updated_at = now(),
    close_reason = left(btrim(p_reason), 200) where id = q.id returning * into q;
  return public.bq_view(q) || jsonb_build_object('gateway_qr_id', q.gateway_qr_id);
end $$;

-- Razorpay keys for bill QRs only: captains (waiter role) may print a bill with its QR, so they are allowed here,
-- unlike pay_keys_for (taking a payment link). The keys never leave the Edge Function.
create or replace function public.bq_keys_for(p_company uuid, p_user uuid)
returns table (key_id text, key_secret text, mode text) language plpgsql stable security definer set search_path = public, pg_temp as $$
begin
  if coalesce(public.pay_role(p_company, p_user), '') not in ('owner','manager','cashier','waiter') then
    raise exception 'not_allowed: you cannot make bill QRs for this shop' using errcode = '42501';
  end if;
  return query select a.key_id, d.decrypted_secret::text, a.mode
    from public.shop_payment_accounts a join vault.decrypted_secrets d on d.id = a.secret_id
   where a.company_id = p_company and a.provider = 'razorpay';
end $$;
revoke all on function public.bq_keys_for(uuid, uuid) from public, anon, authenticated;
grant execute on function public.bq_keys_for(uuid, uuid) to service_role;

-- Only the Edge Function (service role) calls these.
revoke all on function public.bq_begin(uuid, uuid, text, text, text, text, text, bigint, text) from public, anon, authenticated;
revoke all on function public.bq_created(uuid, text, text) from public, anon, authenticated;
revoke all on function public.bq_failed(uuid, text) from public, anon, authenticated;
revoke all on function public.bq_credit(uuid, text, bigint, text, timestamptz) from public, anon, authenticated;
revoke all on function public.bq_take_check(uuid) from public, anon, authenticated;
revoke all on function public.bq_get(uuid, uuid) from public, anon, authenticated;
revoke all on function public.bq_monitor(uuid, uuid) from public, anon, authenticated;
revoke all on function public.bq_close(uuid, uuid, text) from public, anon, authenticated;
grant execute on function public.bq_begin(uuid, uuid, text, text, text, text, text, bigint, text) to service_role;
grant execute on function public.bq_created(uuid, text, text) to service_role;
grant execute on function public.bq_failed(uuid, text) to service_role;
grant execute on function public.bq_credit(uuid, text, bigint, text, timestamptz) to service_role;
grant execute on function public.bq_take_check(uuid) to service_role;
grant execute on function public.bq_get(uuid, uuid) to service_role;
grant execute on function public.bq_monitor(uuid, uuid) to service_role;
grant execute on function public.bq_close(uuid, uuid, text) to service_role;

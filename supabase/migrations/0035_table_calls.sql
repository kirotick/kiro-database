-- 0035_table_calls.sql  (KIRO, 1 Jan 2027). Safe to run twice.
-- Stage 2 of the QR plan (owner, 31 Dec 2026): from the table QR page a guest can call a waiter, ask for the bill or ask
-- for water. The shop's devices ring; a waiter taps "I'm going" (so two waiters do not both go), then "Done". The guest
-- sees "Waiter called", then "<first name> is coming". Taking a QR order (Accept, KOT to the kitchen) is unchanged (0020).
-- Rules:
--   * Guests never touch the table: the Edge Function "table" (service role) calls qr_call / qr_call_status.
--   * A guest sees only their own call, with a key their phone keeps (only its SHA-256 is stored), like QR orders.
--   * One open call of each kind per table (asking again returns the same call). At most 6 calls per table in 10 minutes
--     and 200 per shop in an hour. A call not answered in 20 minutes expires; a "coming" call closes after 30 minutes.
--   * Owner, manager, cashier and waiter see and answer calls; the kitchen does not (role 'orders' minus kitchen).
--   * Two devices cannot both take one call: taking is one atomic update; the second gets ok=false and who took it.
-- Needs 0020 (table QR) and 0022 (role_can).

create table if not exists public.guest_calls (
  id          uuid primary key default gen_random_uuid(),
  company_id  uuid not null references public.companies(id) on delete cascade,
  qr_table_id uuid not null references public.qr_tables(id) on delete cascade,
  table_id    text not null,
  table_name  text not null,
  kind        text not null check (kind in ('waiter', 'bill', 'water')),
  status      text not null default 'open' check (status in ('open', 'coming', 'done', 'expired')),
  key_hash    text not null check (key_hash ~ '^[0-9a-f]{64}$'),
  created_at  timestamptz not null default now(),
  ack_at      timestamptz,
  ack_by      uuid,
  ack_name    text check (ack_name is null or char_length(ack_name) <= 40),
  done_at     timestamptz
);
create index if not exists guest_calls_shop_open on public.guest_calls (company_id, status, created_at);
create index if not exists guest_calls_table_recent on public.guest_calls (qr_table_id, created_at);
alter table public.guest_calls enable row level security;   -- no policies: only the functions below
revoke all on table public.guest_calls from public, anon, authenticated;

-- Old calls close by themselves (run before every read).
create or replace function public.qr_calls_expire(p_company uuid) returns void
language sql volatile security definer set search_path = public, pg_temp as $$
  update public.guest_calls set status = 'expired', done_at = now()
   where company_id = p_company and ((status = 'open' and created_at < now() - interval '20 minutes')
      or (status = 'coming' and ack_at < now() - interval '30 minutes'));
$$;
revoke all on function public.qr_calls_expire(uuid) from public, anon, authenticated;

-- Guest: make a call (through the Edge Function only).
create or replace function public.qr_call(p_token text, p_kind text, p_key_hash text)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare t public.qr_tables; s public.qr_shops; g public.guest_calls; n int;
begin
  if coalesce(p_kind, '') not in ('waiter', 'bill', 'water') then return jsonb_build_object('ok', false, 'error', 'bad_kind'); end if;
  if coalesce(p_key_hash, '') !~ '^[0-9a-f]{64}$' then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  select * into t from public.qr_tables where token = p_token and active;
  if not found then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  select * into s from public.qr_shops where company_id = t.company_id;
  if s.company_id is null or not s.enabled or not public.company_active(t.company_id) or not public.plan_has(t.company_id, 'table_qr') then
    return jsonb_build_object('ok', false, 'error', 'off');
  end if;
  perform pg_advisory_xact_lock(hashtextextended('kiro-call:' || t.id::text, 0));
  perform public.qr_calls_expire(t.company_id);
  -- Asking again for the same thing at the same table: the open call comes back (no second ring).
  select * into g from public.guest_calls where qr_table_id = t.id and kind = p_kind and status in ('open', 'coming') order by created_at desc limit 1;
  if found then return jsonb_build_object('ok', true, 'id', g.id, 'status', g.status, 'kind', g.kind, 'again', true, 'same_phone', g.key_hash = p_key_hash); end if;
  select count(*) into n from public.guest_calls where qr_table_id = t.id and created_at > now() - interval '10 minutes';
  if n >= 6 then return jsonb_build_object('ok', false, 'error', 'too_many_calls'); end if;
  select count(*) into n from public.guest_calls where company_id = t.company_id and created_at > now() - interval '1 hour';
  if n >= 200 then return jsonb_build_object('ok', false, 'error', 'too_many_calls'); end if;
  insert into public.guest_calls (company_id, qr_table_id, table_id, table_name, kind, key_hash)
  values (t.company_id, t.id, t.table_id, t.name, p_kind, p_key_hash) returning * into g;
  return jsonb_build_object('ok', true, 'id', g.id, 'status', g.status, 'kind', g.kind);
end $$;
revoke all on function public.qr_call(text, text, text) from public, anon, authenticated;
grant execute on function public.qr_call(text, text, text) to service_role;

-- Guest: how is my call going? Only the phone that holds the key may ask. Shows the first name only.
create or replace function public.qr_call_status(p_id uuid, p_key_hash text)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare g public.guest_calls;
begin
  select * into g from public.guest_calls where id = p_id;
  if not found or g.key_hash <> coalesce(p_key_hash, '') then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  perform public.qr_calls_expire(g.company_id);
  select * into g from public.guest_calls where id = p_id;
  return jsonb_build_object('ok', true, 'id', g.id, 'kind', g.kind, 'status', g.status, 'table', g.table_name,
    'name', case when g.status = 'coming' then nullif(split_part(btrim(coalesce(g.ack_name, '')), ' ', 1), '') end,
    'created_at', g.created_at, 'ack_at', g.ack_at);
end $$;
revoke all on function public.qr_call_status(uuid, text) from public, anon, authenticated;
grant execute on function public.qr_call_status(uuid, text) to service_role;

-- Staff: who may answer calls (the kitchen does not go to tables).
create or replace function public.qr_call_role_ok(p_company uuid) returns boolean
language sql stable security definer set search_path = public, pg_temp as $$
  select coalesce(public.my_role_in(p_company) in ('owner', 'manager', 'cashier', 'waiter'), false) $$;
revoke all on function public.qr_call_role_ok(uuid) from public, anon;
grant execute on function public.qr_call_role_ok(uuid) to authenticated;

-- Staff: open and "coming" calls of the shop, oldest first.
create or replace function public.qr_calls(p_company uuid)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
begin
  if not public.qr_call_role_ok(p_company) then raise exception 'not_allowed' using errcode = '42501'; end if;
  perform public.qr_calls_expire(p_company);
  return coalesce((select jsonb_agg(jsonb_build_object('id', g.id, 'tableId', g.table_id, 'tableName', g.table_name, 'kind', g.kind,
      'status', g.status, 'createdAt', g.created_at, 'ackAt', g.ack_at, 'ackName', g.ack_name, 'mine', g.ack_by = auth.uid()) order by g.created_at)
    from public.guest_calls g where g.company_id = p_company and g.status in ('open', 'coming')), '[]'::jsonb);
end $$;
revoke all on function public.qr_calls(uuid) from public, anon;
grant execute on function public.qr_calls(uuid) to authenticated;

-- Staff: "I'm going". One device wins; the others are told who is going.
create or replace function public.qr_call_ack(p_id uuid)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare g public.guest_calls; v_name text;
begin
  select * into g from public.guest_calls where id = p_id;
  if not found then raise exception 'invalid_input: call not found' using errcode = '22023'; end if;
  if not public.qr_call_role_ok(g.company_id) then raise exception 'not_allowed' using errcode = '42501'; end if;
  select left(btrim(name), 40) into v_name from public.staff where company_id = g.company_id and user_id = auth.uid() and active limit 1;
  update public.guest_calls set status = 'coming', ack_at = now(), ack_by = auth.uid(), ack_name = coalesce(nullif(v_name, ''), 'A waiter')
   where id = p_id and status = 'open' returning * into g;
  if not found then
    select * into g from public.guest_calls where id = p_id;
    return jsonb_build_object('ok', false, 'status', g.status, 'ackName', g.ack_name);
  end if;
  return jsonb_build_object('ok', true, 'status', g.status, 'ackName', g.ack_name);
end $$;
revoke all on function public.qr_call_ack(uuid) from public, anon;
grant execute on function public.qr_call_ack(uuid) to authenticated;

-- Staff: done (the guest was helped). Works on an open call too (a waiter who was already at the table).
create or replace function public.qr_call_done(p_id uuid)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare g public.guest_calls; v_name text;
begin
  select * into g from public.guest_calls where id = p_id;
  if not found then raise exception 'invalid_input: call not found' using errcode = '22023'; end if;
  if not public.qr_call_role_ok(g.company_id) then raise exception 'not_allowed' using errcode = '42501'; end if;
  select left(btrim(name), 40) into v_name from public.staff where company_id = g.company_id and user_id = auth.uid() and active limit 1;
  update public.guest_calls set status = 'done', done_at = now(), ack_by = coalesce(ack_by, auth.uid()), ack_at = coalesce(ack_at, now()),
         ack_name = coalesce(ack_name, nullif(v_name, ''), 'A waiter')
   where id = p_id and status in ('open', 'coming') returning * into g;
  return jsonb_build_object('ok', found, 'status', (select status from public.guest_calls where id = p_id));
end $$;
revoke all on function public.qr_call_done(uuid) from public, anon;
grant execute on function public.qr_call_done(uuid) to authenticated;

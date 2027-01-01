-- 0036_table_calls_more.sql  (KIRO, 1 Jan 2027). Safe to run twice. Needs 0035.
-- Owner, 1 Jan 2027: "also call manager ... water related stuff ... take the bill ... full working".
--   * New call: "Call the manager". Only the owner and managers see it and answer it (a waiter cannot close it).
--   * Water: the guest picks Normal, Bottled or Warm water.   Bill: the guest says how they will pay: Cash, UPI or Card.
--     Stored in guest_calls.detail; checked against the kind, so nothing else can be written there.
--   * The old 3-argument qr_call stays (no detail), so the server keeps working before and after this runs.

alter table public.guest_calls add column if not exists detail text;
alter table public.guest_calls drop constraint if exists guest_calls_kind_check;
alter table public.guest_calls add constraint guest_calls_kind_check check (kind in ('waiter', 'bill', 'water', 'manager'));
alter table public.guest_calls drop constraint if exists guest_calls_detail_check;
alter table public.guest_calls add constraint guest_calls_detail_check check (
  detail is null or (kind = 'water' and detail in ('normal', 'bottle', 'warm')) or (kind = 'bill' and detail in ('cash', 'upi', 'card')));

create or replace function public.qr_call_detail_ok(p_kind text, p_detail text) returns boolean
language sql immutable set search_path = public, pg_temp as $$
  select p_detail is null or (p_kind = 'water' and p_detail in ('normal', 'bottle', 'warm')) or (p_kind = 'bill' and p_detail in ('cash', 'upi', 'card')) $$;
revoke all on function public.qr_call_detail_ok(text, text) from public, anon, authenticated;

-- Guest: make a call (through the Edge Function only).
create or replace function public.qr_call(p_token text, p_kind text, p_key_hash text, p_detail text)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare t public.qr_tables; s public.qr_shops; g public.guest_calls; n int; v_detail text := nullif(btrim(coalesce(p_detail, '')), '');
begin
  if coalesce(p_kind, '') not in ('waiter', 'bill', 'water', 'manager') then return jsonb_build_object('ok', false, 'error', 'bad_kind'); end if;
  if not public.qr_call_detail_ok(p_kind, v_detail) then return jsonb_build_object('ok', false, 'error', 'bad_kind'); end if;
  if coalesce(p_key_hash, '') !~ '^[0-9a-f]{64}$' then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  select * into t from public.qr_tables where token = p_token and active;
  if not found then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  select * into s from public.qr_shops where company_id = t.company_id;
  if s.company_id is null or not s.enabled or not public.company_active(t.company_id) or not public.plan_has(t.company_id, 'table_qr') then
    return jsonb_build_object('ok', false, 'error', 'off');
  end if;
  perform pg_advisory_xact_lock(hashtextextended('kiro-call:' || t.id::text, 0));
  perform public.qr_calls_expire(t.company_id);
  -- Asking again for the same thing at the same table: the open call comes back (no second ring). A new choice
  -- (Bottled instead of Normal, UPI instead of Cash) updates an open call that nobody has taken yet.
  select * into g from public.guest_calls where qr_table_id = t.id and kind = p_kind and status in ('open', 'coming') order by created_at desc limit 1;
  if found then
    if g.status = 'open' and v_detail is not null and g.detail is distinct from v_detail then
      update public.guest_calls set detail = v_detail where id = g.id returning * into g;
    end if;
    return jsonb_build_object('ok', true, 'id', g.id, 'status', g.status, 'kind', g.kind, 'detail', g.detail, 'again', true, 'same_phone', g.key_hash = p_key_hash);
  end if;
  select count(*) into n from public.guest_calls where qr_table_id = t.id and created_at > now() - interval '10 minutes';
  if n >= 6 then return jsonb_build_object('ok', false, 'error', 'too_many_calls'); end if;
  select count(*) into n from public.guest_calls where company_id = t.company_id and created_at > now() - interval '1 hour';
  if n >= 200 then return jsonb_build_object('ok', false, 'error', 'too_many_calls'); end if;
  insert into public.guest_calls (company_id, qr_table_id, table_id, table_name, kind, detail, key_hash)
  values (t.company_id, t.id, t.table_id, t.name, p_kind, v_detail, p_key_hash) returning * into g;
  return jsonb_build_object('ok', true, 'id', g.id, 'status', g.status, 'kind', g.kind, 'detail', g.detail);
end $$;
revoke all on function public.qr_call(text, text, text, text) from public, anon, authenticated;
grant execute on function public.qr_call(text, text, text, text) to service_role;

create or replace function public.qr_call(p_token text, p_kind text, p_key_hash text)
returns jsonb language sql volatile security definer set search_path = public, pg_temp as $$
  select public.qr_call(p_token, p_kind, p_key_hash, null) $$;
revoke all on function public.qr_call(text, text, text) from public, anon, authenticated;
grant execute on function public.qr_call(text, text, text) to service_role;

create or replace function public.qr_call_status(p_id uuid, p_key_hash text)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare g public.guest_calls;
begin
  select * into g from public.guest_calls where id = p_id;
  if not found or g.key_hash <> coalesce(p_key_hash, '') then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  perform public.qr_calls_expire(g.company_id);
  select * into g from public.guest_calls where id = p_id;
  return jsonb_build_object('ok', true, 'id', g.id, 'kind', g.kind, 'detail', g.detail, 'status', g.status, 'table', g.table_name,
    'name', case when g.status = 'coming' then nullif(split_part(btrim(coalesce(g.ack_name, '')), ' ', 1), '') end,
    'created_at', g.created_at, 'ack_at', g.ack_at);
end $$;
revoke all on function public.qr_call_status(uuid, text) from public, anon, authenticated;
grant execute on function public.qr_call_status(uuid, text) to service_role;

-- Staff: may this login see and answer this kind of call? Manager calls: owner and managers only.
create or replace function public.qr_call_kind_ok(p_company uuid, p_kind text) returns boolean
language sql stable security definer set search_path = public, pg_temp as $$
  select coalesce(case when p_kind = 'manager' then public.my_role_in(p_company) in ('owner', 'manager')
                       else public.my_role_in(p_company) in ('owner', 'manager', 'cashier', 'waiter') end, false) $$;
revoke all on function public.qr_call_kind_ok(uuid, text) from public, anon;
grant execute on function public.qr_call_kind_ok(uuid, text) to authenticated;

create or replace function public.qr_calls(p_company uuid)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare v_mgr boolean;
begin
  if not public.qr_call_role_ok(p_company) then raise exception 'not_allowed' using errcode = '42501'; end if;
  v_mgr := public.qr_call_kind_ok(p_company, 'manager');
  perform public.qr_calls_expire(p_company);
  return coalesce((select jsonb_agg(jsonb_build_object('id', g.id, 'tableId', g.table_id, 'tableName', g.table_name, 'kind', g.kind, 'detail', g.detail,
      'status', g.status, 'createdAt', g.created_at, 'ackAt', g.ack_at, 'ackName', g.ack_name, 'mine', g.ack_by = auth.uid()) order by g.created_at)
    from public.guest_calls g where g.company_id = p_company and g.status in ('open', 'coming') and (g.kind <> 'manager' or v_mgr)), '[]'::jsonb);
end $$;
revoke all on function public.qr_calls(uuid) from public, anon;
grant execute on function public.qr_calls(uuid) to authenticated;

create or replace function public.qr_call_ack(p_id uuid)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare g public.guest_calls; v_name text;
begin
  select * into g from public.guest_calls where id = p_id;
  if not found then raise exception 'invalid_input: call not found' using errcode = '22023'; end if;
  if not public.qr_call_kind_ok(g.company_id, g.kind) then raise exception 'not_allowed' using errcode = '42501'; end if;
  select left(btrim(name), 40) into v_name from public.staff where company_id = g.company_id and user_id = auth.uid() and active limit 1;
  update public.guest_calls set status = 'coming', ack_at = now(), ack_by = auth.uid(),
         ack_name = coalesce(nullif(v_name, ''), case when g.kind = 'manager' then 'The manager' else 'A waiter' end)
   where id = p_id and status = 'open' returning * into g;
  if not found then
    select * into g from public.guest_calls where id = p_id;
    return jsonb_build_object('ok', false, 'status', g.status, 'ackName', g.ack_name);
  end if;
  return jsonb_build_object('ok', true, 'status', g.status, 'ackName', g.ack_name);
end $$;
revoke all on function public.qr_call_ack(uuid) from public, anon;
grant execute on function public.qr_call_ack(uuid) to authenticated;

create or replace function public.qr_call_done(p_id uuid)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare g public.guest_calls; v_name text;
begin
  select * into g from public.guest_calls where id = p_id;
  if not found then raise exception 'invalid_input: call not found' using errcode = '22023'; end if;
  if not public.qr_call_kind_ok(g.company_id, g.kind) then raise exception 'not_allowed' using errcode = '42501'; end if;
  select left(btrim(name), 40) into v_name from public.staff where company_id = g.company_id and user_id = auth.uid() and active limit 1;
  update public.guest_calls set status = 'done', done_at = now(), ack_by = coalesce(ack_by, auth.uid()), ack_at = coalesce(ack_at, now()),
         ack_name = coalesce(ack_name, nullif(v_name, ''), case when g.kind = 'manager' then 'The manager' else 'A waiter' end)
   where id = p_id and status in ('open', 'coming') returning * into g;
  return jsonb_build_object('ok', found, 'status', (select status from public.guest_calls where id = p_id));
end $$;
revoke all on function public.qr_call_done(uuid) from public, anon;
grant execute on function public.qr_call_done(uuid) to authenticated;

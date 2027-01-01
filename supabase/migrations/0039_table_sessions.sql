-- 0039_table_sessions.sql  (KIRO, 2 Jan 2027). Safe to run twice. Needs 0020 (table QR) and 0035 (calls).
-- Secure QR table ordering: dining sessions and approved phones (owner spec "Secure QR Table Ordering & Real-Time
-- Session Management"; owner choices 1 Jan 2027: the waiter approves each phone; a guest asks, staff confirm opening).
--
-- Model
--   * qr_tables.token (the printed QR) only says WHICH table. It never lets anyone order by itself.
--   * table_sessions: one dining session per visit. At most ONE live session per table (requested or open), enforced by
--     a unique partial index, so two phones asking at the same moment end up in the same session, never two.
--   * session_devices: each phone that asks to order. The phone keeps a random secret; the server keeps only its
--     SHA-256. A phone may order only while its row is 'allowed' AND its session is 'open'.
--   * A guest taps Start ordering: if the table has no live session, a 'requested' session is made and the phone waits.
--     The waiter sees "New phone at Table 4 - Allow / Don't allow". Allowing the first phone opens the table.
--     Friends at the table ask too and are allowed one by one. A stranger with an old photo of the QR is just another
--     waiting phone that the waiter does not allow (no PIN to guess, nothing to replay).
--   * Staff close the table after payment: the session closes and every phone's access ends at once. The same QR then
--     starts a brand-new session; old phone secrets never work again (they belong to the closed session).
--   * Sessions that nobody answers close after 15 minutes; open sessions with no activity close after 4 hours.
--   * Per shop switch qr_shops.check_phones (default off, so no shop changes until the owner turns it on in the app).
--     When it is on, an order without an allowed phone in an open session is refused by the database itself.
-- Nobody reads these tables directly (RLS on, no policies). Guests reach them only through the "table" Edge Function
-- (service role); staff through the functions below, checked by role. Staff actions go to the audit log; every phone's
-- request, decision and last activity stay in session_devices.

alter table public.qr_shops add column if not exists check_phones boolean not null default false;

create table if not exists public.table_sessions (
  id            uuid primary key default gen_random_uuid(),
  company_id    uuid not null references public.companies(id) on delete cascade,
  qr_table_id   uuid not null references public.qr_tables(id) on delete cascade,
  table_id      text not null,
  table_name    text not null,
  status        text not null check (status in ('requested', 'open', 'closed')),
  requested_at  timestamptz not null default now(),
  opened_at     timestamptz,
  opened_by     uuid,
  opened_name   text check (opened_name is null or char_length(opened_name) <= 60),
  last_activity timestamptz not null default now(),
  closed_at     timestamptz,
  closed_by     uuid,
  close_reason  text check (close_reason is null or close_reason in ('staff', 'paid', 'no_answer', 'idle', 'not_allowed', 'table_removed')),
  check ((status = 'closed') = (closed_at is not null)),
  check ((status = 'open') <= (opened_at is not null))
);
create unique index if not exists table_sessions_one_live on public.table_sessions (qr_table_id) where status in ('requested', 'open');
create index if not exists table_sessions_shop on public.table_sessions (company_id, status);

create table if not exists public.session_devices (
  id            uuid primary key default gen_random_uuid(),
  session_id    uuid not null references public.table_sessions(id) on delete cascade,
  company_id    uuid not null references public.companies(id) on delete cascade,
  key_hash      text not null check (key_hash ~ '^[0-9a-f]{64}$'),
  label         text not null default 'A phone' check (char_length(label) between 1 and 40),
  status        text not null check (status in ('waiting', 'allowed', 'denied', 'revoked', 'ended')),
  requested_at  timestamptz not null default now(),
  decided_at    timestamptz,
  decided_by    uuid,
  decided_name  text check (decided_name is null or char_length(decided_name) <= 60),
  last_seen_at  timestamptz not null default now(),
  orders        int not null default 0,
  unique (session_id, key_hash)
);
create index if not exists session_devices_shop on public.session_devices (company_id, status);

alter table public.guest_orders add column if not exists session_id uuid references public.table_sessions(id) on delete set null;
alter table public.guest_orders add column if not exists device_id uuid references public.session_devices(id) on delete set null;

alter table public.table_sessions enable row level security;
alter table public.session_devices enable row level security;
revoke all on table public.table_sessions, public.session_devices from public, anon, authenticated;

-- ---------- Housekeeping ----------
create or replace function public.qr_sessions_expire(p_company uuid) returns void
language plpgsql volatile security definer set search_path = public, pg_temp as $$
begin
  update public.session_devices d set status = 'ended' from public.table_sessions s
   where s.id = d.session_id and s.company_id = p_company and d.status in ('waiting', 'allowed')
     and ((s.status = 'requested' and s.requested_at < now() - interval '15 minutes')
       or (s.status = 'open' and s.last_activity < now() - interval '4 hours'));
  update public.table_sessions set status = 'closed', closed_at = now(),
         close_reason = case when status = 'requested' then 'no_answer' else 'idle' end
   where company_id = p_company and ((status = 'requested' and requested_at < now() - interval '15 minutes')
      or (status = 'open' and last_activity < now() - interval '4 hours'));
  -- A phone nobody answered for 15 minutes on an open table stops waiting (it can ask again).
  update public.session_devices set status = 'ended'
   where company_id = p_company and status = 'waiting' and requested_at < now() - interval '15 minutes';
end $$;
revoke all on function public.qr_sessions_expire(uuid) from public, anon, authenticated;

-- ---------- Guest (through the Edge Function only) ----------
-- Start ordering: join the table's live session (making a 'requested' one if there is none). Same phone again = same row.
create or replace function public.qr_join(p_token text, p_key_hash text, p_label text)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare t public.qr_tables; sh public.qr_shops; s public.table_sessions; d public.session_devices; n int;
        v_label text := left(nullif(btrim(regexp_replace(coalesce(p_label, ''), '[^A-Za-z0-9 .,()''/-]', '', 'g')), ''), 40);
begin
  if coalesce(p_key_hash, '') !~ '^[0-9a-f]{64}$' then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  select * into t from public.qr_tables where token = p_token and active;
  if not found then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  select * into sh from public.qr_shops where company_id = t.company_id;
  if sh.company_id is null or not sh.enabled or not public.company_active(t.company_id) or not public.plan_has(t.company_id, 'table_qr') then
    return jsonb_build_object('ok', false, 'error', 'off'); end if;
  if not sh.check_phones then return jsonb_build_object('ok', true, 'check', false); end if;
  perform pg_advisory_xact_lock(hashtextextended('kiro-session:' || t.id::text, 0));
  perform public.qr_sessions_expire(t.company_id);
  select * into s from public.table_sessions where qr_table_id = t.id and status in ('requested', 'open');
  if found then
    select * into d from public.session_devices where session_id = s.id and key_hash = p_key_hash;
    if found then
      if d.status = 'ended' then   -- waited too long: ask again
        update public.session_devices set status = 'waiting', requested_at = now(), last_seen_at = now() where id = d.id returning * into d;
      else
        update public.session_devices set last_seen_at = now() where id = d.id returning * into d;
      end if;
      return jsonb_build_object('ok', true, 'check', true, 'session', s.status, 'device', d.status, 'again', true);
    end if;
    select count(*) into n from public.session_devices where session_id = s.id;
    if n >= 16 then return jsonb_build_object('ok', false, 'error', 'too_many_phones'); end if;
  end if;
  -- Limits against a flood of requests from one table or one shop.
  select count(*) into n from public.session_devices d2 join public.table_sessions s2 on s2.id = d2.session_id
   where s2.qr_table_id = t.id and d2.requested_at > now() - interval '10 minutes';
  if n >= 12 then return jsonb_build_object('ok', false, 'error', 'too_many_calls'); end if;
  select count(*) into n from public.session_devices where company_id = t.company_id and requested_at > now() - interval '1 hour';
  if n >= 300 then return jsonb_build_object('ok', false, 'error', 'too_many_calls'); end if;
  if s.id is null then
    insert into public.table_sessions (company_id, qr_table_id, table_id, table_name, status)
    values (t.company_id, t.id, t.table_id, t.name, 'requested') returning * into s;
  end if;
  insert into public.session_devices (session_id, company_id, key_hash, label, status)
  values (s.id, t.company_id, p_key_hash, coalesce(v_label, 'A phone'), 'waiting') returning * into d;
  return jsonb_build_object('ok', true, 'check', true, 'session', s.status, 'device', d.status, 'again', false);
end $$;
revoke all on function public.qr_join(text, text, text) from public, anon, authenticated;
grant execute on function public.qr_join(text, text, text) to service_role;

-- Where does this phone stand? (polled by the guest page). Only the phone's own row, found by table + secret.
create or replace function public.qr_join_status(p_token text, p_key_hash text)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare t public.qr_tables; sh public.qr_shops; s public.table_sessions; d public.session_devices;
begin
  select * into t from public.qr_tables where token = p_token and active;
  if not found then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  select * into sh from public.qr_shops where company_id = t.company_id;
  if sh.company_id is null or not sh.check_phones then return jsonb_build_object('ok', true, 'check', false); end if;
  perform public.qr_sessions_expire(t.company_id);
  select d2.* into d from public.session_devices d2 join public.table_sessions s2 on s2.id = d2.session_id
   where s2.qr_table_id = t.id and d2.key_hash = coalesce(p_key_hash, '') order by d2.requested_at desc limit 1;
  if not found then return jsonb_build_object('ok', true, 'check', true, 'device', 'none', 'session', 'none'); end if;
  select * into s from public.table_sessions where id = d.session_id;
  if s.status = 'closed' then return jsonb_build_object('ok', true, 'check', true, 'device', 'none', 'session', 'closed'); end if;
  update public.session_devices set last_seen_at = now() where id = d.id;
  return jsonb_build_object('ok', true, 'check', true, 'device', d.status, 'session', s.status,
    'by', case when d.status = 'allowed' then nullif(split_part(btrim(coalesce(d.decided_name, '')), ' ', 1), '') end);
end $$;
revoke all on function public.qr_join_status(text, text) from public, anon, authenticated;
grant execute on function public.qr_join_status(text, text) to service_role;

-- Place an order with the phone's secret. With check_phones on, only an allowed phone in an open session may order;
-- the order is tied to that session and phone. Same send twice (idem) = the first order back, as before.
create or replace function public.qr_place(p_token text, p_lines jsonb, p_total bigint, p_note text, p_idem text, p_key_hash text, p_device_hash text)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare t public.qr_tables; sh public.qr_shops; g public.guest_orders; n int; s public.table_sessions; d public.session_devices;
begin
  select * into t from public.qr_tables where token = p_token and active;
  if not found then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  select * into sh from public.qr_shops where company_id = t.company_id;
  if sh.company_id is null or not sh.enabled or not public.company_active(t.company_id) then return jsonb_build_object('ok', false, 'error', 'off'); end if;
  select * into g from public.guest_orders where company_id = t.company_id and idem = p_idem;
  if found then
    if g.key_hash <> p_key_hash then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
    return jsonb_build_object('ok', true, 'id', g.id, 'status', g.status, 'total_paise', g.total_paise, 'mode', g.mode, 'again', true);
  end if;
  if sh.check_phones then
    perform pg_advisory_xact_lock(hashtextextended('kiro-session:' || t.id::text, 0));
    perform public.qr_sessions_expire(t.company_id);
    select * into s from public.table_sessions where qr_table_id = t.id and status = 'open';
    if not found then return jsonb_build_object('ok', false, 'error', 'table_closed'); end if;
    select * into d from public.session_devices where session_id = s.id and key_hash = coalesce(p_device_hash, '');
    if not found or d.status <> 'allowed' then return jsonb_build_object('ok', false, 'error', 'phone_not_allowed'); end if;
  end if;
  select count(*) into n from public.guest_orders where qr_table_id = t.id and created_at > now() - interval '10 minutes';
  if n >= 15 then return jsonb_build_object('ok', false, 'error', 'too_many'); end if;
  select count(*) into n from public.guest_orders where company_id = t.company_id and created_at > now() - interval '1 hour';
  if n >= 300 then return jsonb_build_object('ok', false, 'error', 'too_many'); end if;
  insert into public.guest_orders (company_id, qr_table_id, table_id, table_name, lines, total_paise, mode, status, note, idem, key_hash, session_id, device_id)
  values (t.company_id, t.id, t.table_id, t.name, p_lines, p_total, sh.mode,
          case when sh.mode = 'pay_first' then 'awaiting_payment' else 'placed' end, left(btrim(coalesce(p_note, '')), 200), p_idem, p_key_hash, s.id, d.id)
  returning * into g;
  if d.id is not null then
    update public.session_devices set orders = orders + 1, last_seen_at = now() where id = d.id;
    update public.table_sessions set last_activity = now() where id = s.id;
  end if;
  return jsonb_build_object('ok', true, 'id', g.id, 'status', g.status, 'total_paise', g.total_paise, 'mode', g.mode);
end $$;
revoke all on function public.qr_place(text, jsonb, bigint, text, text, text, text) from public, anon, authenticated;
grant execute on function public.qr_place(text, jsonb, bigint, text, text, text, text) to service_role;
-- The old 6-part call (a server not yet updated) has no phone secret: with check_phones on it is refused.
create or replace function public.qr_place(p_token text, p_lines jsonb, p_total bigint, p_note text, p_idem text, p_key_hash text)
returns jsonb language sql volatile security definer set search_path = public, pg_temp as $$
  select public.qr_place(p_token, p_lines, p_total, p_note, p_idem, p_key_hash, null) $$;
revoke all on function public.qr_place(text, jsonb, bigint, text, text, text) from public, anon, authenticated;
grant execute on function public.qr_place(text, jsonb, bigint, text, text, text) to service_role;

-- ---------- Staff ----------
create or replace function public.qr_staff_name(p_company uuid) returns text
language sql stable security definer set search_path = public, pg_temp as $$
  select left(btrim(name), 60) from public.staff where company_id = p_company and user_id = auth.uid() and active limit 1 $$;
revoke all on function public.qr_staff_name(uuid) from public, anon, authenticated;

-- Live tables with their phones (waiting first). Owner, manager, cashier, captain.
create or replace function public.qr_sessions(p_company uuid)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
begin
  if not public.qr_call_role_ok(p_company) then raise exception 'not_allowed' using errcode = '42501'; end if;
  perform public.qr_sessions_expire(p_company);
  return jsonb_build_object('checkPhones', coalesce((select check_phones from public.qr_shops where company_id = p_company), false),
    'sessions', coalesce((select jsonb_agg(jsonb_build_object('id', s.id, 'tableId', s.table_id, 'tableName', s.table_name, 'status', s.status,
      'requestedAt', s.requested_at, 'openedAt', s.opened_at, 'openedBy', s.opened_name, 'lastActivity', s.last_activity,
      'devices', coalesce((select jsonb_agg(jsonb_build_object('id', d.id, 'label', d.label, 'status', d.status, 'requestedAt', d.requested_at,
          'lastSeen', d.last_seen_at, 'orders', d.orders, 'by', d.decided_name) order by (d.status = 'waiting') desc, d.requested_at)
        from public.session_devices d where d.session_id = s.id and d.status in ('waiting', 'allowed')), '[]'::jsonb)) order by s.requested_at)
      from public.table_sessions s where s.company_id = p_company and s.status in ('requested', 'open')), '[]'::jsonb));
end $$;
revoke all on function public.qr_sessions(uuid) from public, anon;
grant execute on function public.qr_sessions(uuid) to authenticated;

-- Allow or refuse a waiting phone. Allowing the first phone of a requested table opens it.
create or replace function public.qr_device_decide(p_device uuid, p_allow boolean)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare d public.session_devices; s public.table_sessions; v_name text; n int;
begin
  select * into d from public.session_devices where id = p_device;
  if not found then raise exception 'invalid_input: phone not found' using errcode = '22023'; end if;
  if not public.qr_call_role_ok(d.company_id) then raise exception 'not_allowed' using errcode = '42501'; end if;
  select * into s from public.table_sessions where id = d.session_id;
  perform pg_advisory_xact_lock(hashtextextended('kiro-session:' || s.qr_table_id::text, 0));
  select * into d from public.session_devices where id = p_device;
  select * into s from public.table_sessions where id = d.session_id;
  if s.status = 'closed' then return jsonb_build_object('ok', false, 'error', 'table_closed'); end if;
  if d.status <> 'waiting' then return jsonb_build_object('ok', false, 'status', d.status, 'by', d.decided_name); end if;   -- someone else answered
  v_name := coalesce(public.qr_staff_name(d.company_id), 'Staff');
  update public.session_devices set status = case when p_allow then 'allowed' else 'denied' end, decided_at = now(), decided_by = auth.uid(), decided_name = v_name
   where id = d.id;
  if p_allow and s.status = 'requested' then
    update public.table_sessions set status = 'open', opened_at = now(), opened_by = auth.uid(), opened_name = v_name, last_activity = now() where id = s.id;
    insert into public.audit_log (company_id, actor_user_id, action, detail) values (d.company_id, auth.uid(), 'QR table opened', 'Table ' || s.table_name || ': ' || d.label);
  elsif p_allow then
    update public.table_sessions set last_activity = now() where id = s.id;
  else
    insert into public.audit_log (company_id, actor_user_id, action, detail) values (d.company_id, auth.uid(), 'QR phone not allowed', 'Table ' || s.table_name || ': ' || d.label);
    -- A requested table whose only phones were refused closes again.
    if s.status = 'requested' then
      select count(*) into n from public.session_devices where session_id = s.id and status in ('waiting', 'allowed');
      if n = 0 then update public.table_sessions set status = 'closed', closed_at = now(), closed_by = auth.uid(), close_reason = 'not_allowed' where id = s.id; end if;
    end if;
  end if;
  return jsonb_build_object('ok', true, 'status', case when p_allow then 'allowed' else 'denied' end);
end $$;
revoke all on function public.qr_device_decide(uuid, boolean) from public, anon;
grant execute on function public.qr_device_decide(uuid, boolean) to authenticated;

-- Take an allowed phone off the table (a suspicious phone, or a guest who left).
create or replace function public.qr_device_revoke(p_device uuid)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare d public.session_devices; s public.table_sessions;
begin
  select * into d from public.session_devices where id = p_device;
  if not found then raise exception 'invalid_input: phone not found' using errcode = '22023'; end if;
  if not public.qr_call_role_ok(d.company_id) then raise exception 'not_allowed' using errcode = '42501'; end if;
  update public.session_devices set status = 'revoked', decided_at = now(), decided_by = auth.uid(), decided_name = coalesce(public.qr_staff_name(d.company_id), 'Staff')
   where id = d.id and status in ('waiting', 'allowed');
  select * into s from public.table_sessions where id = d.session_id;
  insert into public.audit_log (company_id, actor_user_id, action, detail) values (d.company_id, auth.uid(), 'QR phone removed', 'Table ' || s.table_name || ': ' || d.label);
  return jsonb_build_object('ok', true);
end $$;
revoke all on function public.qr_device_revoke(uuid) from public, anon;
grant execute on function public.qr_device_revoke(uuid) to authenticated;

-- Close a table's session (after payment and clearing). Every phone's access ends; the QR starts fresh next time.
create or replace function public.qr_session_close(p_session uuid, p_reason text)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare s public.table_sessions; v_reason text := case when p_reason in ('staff', 'paid') then p_reason else 'staff' end;
begin
  select * into s from public.table_sessions where id = p_session;
  if not found then raise exception 'invalid_input: table session not found' using errcode = '22023'; end if;
  if not public.qr_call_role_ok(s.company_id) then raise exception 'not_allowed' using errcode = '42501'; end if;
  perform pg_advisory_xact_lock(hashtextextended('kiro-session:' || s.qr_table_id::text, 0));
  update public.table_sessions set status = 'closed', closed_at = now(), closed_by = auth.uid(), close_reason = v_reason where id = s.id and status <> 'closed';
  if not found then return jsonb_build_object('ok', true, 'again', true); end if;
  update public.session_devices set status = 'ended' where session_id = s.id and status in ('waiting', 'allowed');
  insert into public.audit_log (company_id, actor_user_id, action, detail) values (s.company_id, auth.uid(), 'QR table closed', 'Table ' || s.table_name || case when v_reason = 'paid' then ' (paid)' else '' end);
  return jsonb_build_object('ok', true);
end $$;
revoke all on function public.qr_session_close(uuid, text) from public, anon;
grant execute on function public.qr_session_close(uuid, text) to authenticated;

-- Owner or manager: turn phone checking on or off for the shop.
create or replace function public.qr_set_check_phones(p_company uuid, p_on boolean)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
begin
  if not coalesce(public.my_role_in(p_company) in ('owner', 'manager'), false) then raise exception 'not_allowed' using errcode = '42501'; end if;
  update public.qr_shops set check_phones = coalesce(p_on, false) where company_id = p_company;
  if not found then raise exception 'invalid_input: switch on table QR ordering first' using errcode = '22023'; end if;
  insert into public.audit_log (company_id, actor_user_id, action, detail) values (p_company, auth.uid(), 'QR phone check ' || case when p_on then 'on' else 'off' end, '');
  return jsonb_build_object('ok', true, 'checkPhones', coalesce(p_on, false));
end $$;
revoke all on function public.qr_set_check_phones(uuid, boolean) from public, anon;
grant execute on function public.qr_set_check_phones(uuid, boolean) to authenticated;

-- The table page needs to know whether it must ask for the staff's OK before ordering (same as 0022, plus checkPhones).
create or replace function public.qr_lookup(p_token text)
returns jsonb language plpgsql stable security definer set search_path = public, pg_temp as $$
declare t public.qr_tables; s public.qr_shops; c public.companies; v_provider text;
begin
  if coalesce(p_token, '') !~ '^[2-9A-HJ-NP-Z]{20}$' then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  select * into t from public.qr_tables where token = p_token and active;
  if not found then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  select * into s from public.qr_shops where company_id = t.company_id;
  select * into c from public.companies where id = t.company_id;
  if s.company_id is null or not s.enabled or not public.company_active(t.company_id) or not public.plan_has(t.company_id, 'table_qr') then
    return jsonb_build_object('ok', false, 'error', 'off', 'shop', c.name);
  end if;
  select provider into v_provider from public.shop_payment_accounts where company_id = t.company_id;
  return jsonb_build_object('ok', true, 'company_id', t.company_id, 'shop', c.name, 'qr_table_id', t.id, 'table_id', t.table_id,
    'table', t.name, 'area', t.area, 'mode', s.mode, 'menu', s.menu, 'provider', v_provider, 'check_phones', coalesce(s.check_phones, false));
end $$;
revoke all on function public.qr_lookup(text) from public, anon, authenticated;
grant execute on function public.qr_lookup(text) to service_role;

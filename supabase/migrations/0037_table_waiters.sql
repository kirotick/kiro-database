-- 0037_table_waiters.sql  (KIRO, 1 Jan 2027). Safe to run twice. Needs 0035 and 0036.
-- Owner, 1 Jan 2027: "we need a card for that authority: which table maintaining guy. If that person does not pick it
-- up in 2 min, the manager will get it."
--   * table_waiters: the owner or a manager picks who looks after each table (a waiter, captain/cashier or manager).
--   * A call from an assigned table goes ONLY to that person (and quietly shows to owner/managers, without a ring).
--     If nobody takes it in 2 minutes it is "escalated": owner and managers get it with a ring.
--   * A table with nobody assigned works as before: every waiter, cashier and manager gets the call at once.
--   * "Call the manager" is unchanged (owner and managers only).
--   * Changing who looks after a table is written to the audit log.

create table if not exists public.table_waiters (
  company_id uuid not null references public.companies(id) on delete cascade,
  table_id   text not null check (table_id ~ '^[A-Za-z0-9_-]{1,64}$'),
  user_id    uuid not null,
  set_by     uuid,
  set_at     timestamptz not null default now(),
  primary key (company_id, table_id)
);
alter table public.table_waiters enable row level security;   -- no policies: only the functions below
revoke all on table public.table_waiters from public, anon, authenticated;

alter table public.guest_calls add column if not exists assigned_to uuid;

create or replace function public.qr_is_mgr(p_company uuid) returns boolean
language sql stable security definer set search_path = public, pg_temp as $$
  select coalesce(public.my_role_in(p_company) in ('owner', 'manager'), false) $$;
revoke all on function public.qr_is_mgr(uuid) from public, anon;
grant execute on function public.qr_is_mgr(uuid) to authenticated;

-- Staff who can look after a table: active, with a login, role waiter / cashier / manager / owner.
create or replace function public.qr_waiter_ok(p_company uuid, p_user uuid) returns boolean
language sql stable security definer set search_path = public, pg_temp as $$
  select exists (select 1 from public.staff where company_id = p_company and user_id = p_user and active and role in ('waiter', 'cashier', 'manager', 'owner')) $$;
revoke all on function public.qr_waiter_ok(uuid, uuid) from public, anon, authenticated;

-- The card: every table with who looks after it, and the people who can be picked.
create or replace function public.qr_waiters(p_company uuid)
returns jsonb language plpgsql stable security definer set search_path = public, pg_temp as $$
begin
  if not public.qr_call_role_ok(p_company) then raise exception 'not_allowed' using errcode = '42501'; end if;
  return jsonb_build_object(
    'canEdit', public.qr_is_mgr(p_company),
    'tables', coalesce((select jsonb_agg(jsonb_build_object('tableId', w.table_id, 'userId', w.user_id,
        'name', (select s.name from public.staff s where s.company_id = p_company and s.user_id = w.user_id and s.active limit 1)) order by w.table_id)
      from public.table_waiters w where w.company_id = p_company and public.qr_waiter_ok(p_company, w.user_id)), '[]'::jsonb),
    'people', coalesce((select jsonb_agg(jsonb_build_object('userId', s.user_id, 'name', s.name, 'role', s.role) order by s.name)
      from public.staff s where s.company_id = p_company and s.active and s.user_id is not null and s.role in ('waiter', 'cashier', 'manager', 'owner')), '[]'::jsonb));
end $$;
revoke all on function public.qr_waiters(uuid) from public, anon;
grant execute on function public.qr_waiters(uuid) to authenticated;

-- Owner or manager: set (or clear with null) who looks after a table.
create or replace function public.qr_waiter_set(p_company uuid, p_table_id text, p_user uuid)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare v_old uuid; v_name text;
begin
  if not public.qr_is_mgr(p_company) then raise exception 'not_allowed' using errcode = '42501'; end if;
  if coalesce(p_table_id, '') !~ '^[A-Za-z0-9_-]{1,64}$' then raise exception 'invalid_input: table' using errcode = '22023'; end if;
  if p_user is not null and not public.qr_waiter_ok(p_company, p_user) then raise exception 'invalid_input: pick a waiter, captain or manager who has a login' using errcode = '22023'; end if;
  select user_id into v_old from public.table_waiters where company_id = p_company and table_id = p_table_id;
  if p_user is null then
    delete from public.table_waiters where company_id = p_company and table_id = p_table_id;
  else
    insert into public.table_waiters (company_id, table_id, user_id, set_by) values (p_company, p_table_id, p_user, auth.uid())
    on conflict (company_id, table_id) do update set user_id = excluded.user_id, set_by = excluded.set_by, set_at = now();
  end if;
  if v_old is distinct from p_user then
    select name into v_name from public.staff where company_id = p_company and user_id = p_user limit 1;
    insert into public.audit_log (company_id, actor_user_id, action, detail)
    values (p_company, auth.uid(), 'Table waiter changed', 'Table ' || p_table_id || ': ' || coalesce(v_name, 'nobody'));
  end if;
  return jsonb_build_object('ok', true, 'tableId', p_table_id, 'userId', p_user);
end $$;
revoke all on function public.qr_waiter_set(uuid, text, uuid) from public, anon;
grant execute on function public.qr_waiter_set(uuid, text, uuid) to authenticated;

-- New calls remember who the table belongs to (not for "Call the manager").
create or replace function public.guest_calls_assign() returns trigger
language plpgsql security definer set search_path = public, pg_temp as $$
begin
  if new.kind <> 'manager' and new.assigned_to is null then
    select w.user_id into new.assigned_to from public.table_waiters w
     where w.company_id = new.company_id and w.table_id = new.table_id and public.qr_waiter_ok(new.company_id, w.user_id);
  end if;
  return new;
end $$;
revoke all on function public.guest_calls_assign() from public, anon, authenticated;
drop trigger if exists guest_calls_assign on public.guest_calls;
create trigger guest_calls_assign before insert on public.guest_calls for each row execute function public.guest_calls_assign();

-- Who may see / answer a call. Assigned call: the assigned person; owner/manager (seen quietly, ring after 2 min).
create or replace function public.qr_call_mine(g public.guest_calls) returns boolean
language sql stable security definer set search_path = public, pg_temp as $$
  select case when g.kind = 'manager' then public.qr_is_mgr(g.company_id)
              when g.assigned_to is not null then g.assigned_to = auth.uid() or public.qr_is_mgr(g.company_id)
              else public.qr_call_role_ok(g.company_id) end $$;
revoke all on function public.qr_call_mine(public.guest_calls) from public, anon, authenticated;

create or replace function public.qr_calls(p_company uuid)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare v_mgr boolean; v_me uuid := auth.uid();
begin
  if not public.qr_call_role_ok(p_company) then raise exception 'not_allowed' using errcode = '42501'; end if;
  v_mgr := public.qr_is_mgr(p_company);
  perform public.qr_calls_expire(p_company);
  return coalesce((select jsonb_agg(jsonb_build_object('id', g.id, 'tableId', g.table_id, 'tableName', g.table_name, 'kind', g.kind, 'detail', g.detail,
      'status', g.status, 'createdAt', g.created_at, 'ackAt', g.ack_at, 'ackName', g.ack_name, 'mine', g.ack_by = v_me,
      'assignedName', case when g.assigned_to is not null then (select s.name from public.staff s where s.company_id = p_company and s.user_id = g.assigned_to limit 1) end,
      'forMe', g.assigned_to = v_me,
      'escalated', g.assigned_to is not null and g.status = 'open' and g.created_at < now() - interval '2 minutes',
      -- ring: this device should ring for it (the app rings once per call, and once more when it escalates).
      'ring', g.status = 'open' and (case when g.kind = 'manager' then true
                                          when g.assigned_to is null then true
                                          when g.assigned_to = v_me then true
                                          else v_mgr and g.created_at < now() - interval '2 minutes' end))
      order by g.created_at)
    from public.guest_calls g where g.company_id = p_company and g.status in ('open', 'coming') and public.qr_call_mine(g)), '[]'::jsonb);
end $$;
revoke all on function public.qr_calls(uuid) from public, anon;
grant execute on function public.qr_calls(uuid) to authenticated;

create or replace function public.qr_call_ack(p_id uuid)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare g public.guest_calls; v_name text;
begin
  select * into g from public.guest_calls where id = p_id;
  if not found then raise exception 'invalid_input: call not found' using errcode = '22023'; end if;
  if not public.qr_call_mine(g) then raise exception 'not_allowed' using errcode = '42501'; end if;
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
  if not public.qr_call_mine(g) then raise exception 'not_allowed' using errcode = '42501'; end if;
  select left(btrim(name), 40) into v_name from public.staff where company_id = g.company_id and user_id = auth.uid() and active limit 1;
  update public.guest_calls set status = 'done', done_at = now(), ack_by = coalesce(ack_by, auth.uid()), ack_at = coalesce(ack_at, now()),
         ack_name = coalesce(ack_name, nullif(v_name, ''), case when g.kind = 'manager' then 'The manager' else 'A waiter' end)
   where id = p_id and status in ('open', 'coming') returning * into g;
  return jsonb_build_object('ok', found, 'status', (select status from public.guest_calls where id = p_id));
end $$;
revoke all on function public.qr_call_done(uuid) from public, anon;
grant execute on function public.qr_call_done(uuid) to authenticated;

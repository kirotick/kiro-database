-- 0007_pos_v2_backend.sql  (KIRO, 15 Dec 2026)
-- Backend for the KIRO POS v2 app: email + password accounts, staff PINs checked by the server, the shop's data
-- stored in Supabase with conflict checks and history, and a KIRO admin area (all shops, plans, support) that needs
-- two-step sign-in (MFA). Safe to run twice. Owner decisions: Supabase kiro-pos; email + password; admin can see
-- shops and plans, change plans and expiry, and help with support, but cannot read a shop's bills.
--
-- Also closes audit findings that were still open on live (SUPABASE-AUDIT-2026-10-29):
--   C3  a manager could add, promote or remove an owner
--   C4  an unconfirmed email could claim a staff place
--   H2  a shop could lose its last owner
--   H3  staff changes were not in the audit log

set search_path = public, pg_temp;

-- ---------------------------------------------------------------- helpers
create or replace function public.is_owner_of(cid uuid) returns boolean
language sql stable security definer set search_path = public, pg_temp as $$
  select exists (select 1 from public.staff where user_id = auth.uid() and company_id = cid and active and role = 'owner')
$$;

-- KIRO admin with two-step sign-in done in this session (Supabase sets aal2 after an MFA code).
create or replace function public.is_platform_admin_mfa() returns boolean
language sql stable security definer set search_path = public, pg_temp as $$
  select public.is_platform_admin() and coalesce(auth.jwt() ->> 'aal', 'aal1') = 'aal2'
$$;

-- ---------------------------------------------------------------- staff: roles, PINs, audit (C3, C4, H2, H3)
alter table public.staff add column if not exists pin_hash text;
alter table public.staff add column if not exists pin_failed integer not null default 0;
alter table public.staff add column if not exists pin_locked_until timestamptz;
alter table public.staff add column if not exists app_id text;       -- the staff member's id inside the POS app
alter table public.staff drop constraint if exists staff_has_contact;
alter table public.staff drop constraint if exists staff_has_login;
alter table public.staff add constraint staff_has_login check (mobile is not null or email is not null or pin_hash is not null) not valid;
create unique index if not exists staff_company_app_id on public.staff (company_id, app_id) where app_id is not null;
create index if not exists staff_company_idx on public.staff (company_id);

-- Nobody reads the PIN hash through the API, not even the owner.
revoke select on public.staff from authenticated, anon;
grant select (id, company_id, user_id, mobile, name, role, active, created_at, email, app_id, pin_locked_until) on public.staff to authenticated;
-- Writes only to plain columns: the login link (user_id) is set by claim_staff, the PIN by staff_set_pin.
revoke insert, update, delete on public.staff from anon, authenticated;
grant insert (company_id, name, role, mobile, email, app_id, active) on public.staff to authenticated;
grant update (name, role, mobile, email, app_id, active) on public.staff to authenticated;
grant delete on public.staff to authenticated;

-- Owners manage everyone in their shop. Managers manage cashiers, captains (waiter) and kitchen only.
drop policy if exists staff_manage on public.staff;
drop policy if exists staff_owner_manage on public.staff;
drop policy if exists staff_manager_manage on public.staff;
create policy staff_owner_manage on public.staff for all to authenticated
  using (public.is_owner_of(company_id)) with check (public.is_owner_of(company_id));
create policy staff_manager_manage on public.staff for all to authenticated
  using (public.is_manager_of(company_id) and role in ('cashier','waiter','kitchen'))
  with check (public.is_manager_of(company_id) and role in ('cashier','waiter','kitchen'));

create or replace function public.tg_staff_guard() returns trigger
language plpgsql security definer set search_path = public, pg_temp as $$
declare v_cid uuid := coalesce(new.company_id, old.company_id); v_left int;
begin
  if tg_op = 'UPDATE' and new.company_id is distinct from old.company_id then
    raise exception 'not_allowed: staff cannot move to another shop' using errcode = '42501';
  end if;
  -- H2: a shop always keeps at least one active owner.
  if (tg_op = 'DELETE' and old.role = 'owner' and old.active)
     or (tg_op = 'UPDATE' and old.role = 'owner' and old.active and (new.role <> 'owner' or not new.active)) then
    select count(*) into v_left from public.staff where company_id = v_cid and role = 'owner' and active and id <> old.id;
    if v_left = 0 then raise exception 'last_owner: a shop must keep at least one owner' using errcode = '23514'; end if;
  end if;
  -- H3: every change is written to the audit log (never the PIN). Wrong-PIN counters alone are not logged.
  if tg_op = 'UPDATE' and new.role is not distinct from old.role and new.active is not distinct from old.active
     and new.name is not distinct from old.name and new.pin_hash is not distinct from old.pin_hash
     and not (new.pin_locked_until is distinct from old.pin_locked_until and new.pin_locked_until > now())
     and new.user_id is not distinct from old.user_id then
    return new;
  end if;
  insert into public.audit_log (company_id, actor_user_id, action, detail)
  values (v_cid, auth.uid(),
    case tg_op when 'INSERT' then 'Staff added' when 'DELETE' then 'Staff removed' else 'Staff changed' end,
    case tg_op
      when 'INSERT' then new.name || ' (' || new.role || ')'
      when 'DELETE' then old.name || ' (' || old.role || ')'
      else old.name || ': ' || concat_ws(', ',
        case when new.role is distinct from old.role then 'role ' || old.role || ' to ' || new.role end,
        case when new.active is distinct from old.active then case when new.active then 'turned on' else 'turned off' end end,
        case when new.name is distinct from old.name then 'name to ' || new.name end,
        case when new.pin_hash is distinct from old.pin_hash then 'PIN changed' end,
        case when new.pin_locked_until is distinct from old.pin_locked_until and new.pin_locked_until > now() then 'locked after wrong PINs' end,
        case when new.user_id is distinct from old.user_id then 'login linked' end) end);
  return coalesce(new, old);
end $$;
drop trigger if exists staff_guard on public.staff;
create trigger staff_guard after insert or update or delete on public.staff for each row execute function public.tg_staff_guard();

-- C4: a staff place is claimed only by a confirmed email (or a verified phone).
create or replace function public.claim_staff() returns integer
language plpgsql security definer set search_path = public, pg_temp as $$
declare n integer; v_email text; v_confirmed timestamptz;
begin
  if auth.uid() is null then return 0; end if;
  select lower(email), email_confirmed_at into v_email, v_confirmed from auth.users where id = auth.uid();
  update public.staff set user_id = auth.uid()
    where user_id is null and active
      and ((v_confirmed is not null and email is not null and lower(email) = v_email)
        or (mobile is not null and mobile = right(coalesce(auth.jwt() ->> 'phone', ''), 10) and coalesce(auth.jwt() ->> 'phone', '') <> ''));
  get diagnostics n = row_count;
  return n;
end $$;

-- PINs: 4 to 6 digits, stored as a bcrypt hash. Owner sets anyone's, manager sets cashier/captain/kitchen, anyone their own.
create or replace function public.staff_set_pin(p_staff uuid, p_pin text) returns void
language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare s public.staff;
begin
  select * into s from public.staff where id = p_staff;
  if not found then raise exception 'not_found' using errcode = 'P0002'; end if;
  if not (public.is_owner_of(s.company_id) or s.user_id = auth.uid()
          or (public.is_manager_of(s.company_id) and s.role in ('cashier','waiter','kitchen'))) then
    raise exception 'not_allowed' using errcode = '42501';
  end if;
  if coalesce(p_pin, '') !~ '^[0-9]{4,6}$' then raise exception 'invalid_pin: use 4 to 6 digits' using errcode = '22023'; end if;
  if p_pin in ('0000','1111','1234','12345','123456','000000','111111') then raise exception 'weak_pin: choose a PIN that is harder to guess' using errcode = '22023'; end if;
  update public.staff set pin_hash = extensions.crypt(p_pin, extensions.gen_salt('bf', 10)), pin_failed = 0, pin_locked_until = null where id = p_staff;
end $$;

-- Checked by the server: 5 wrong PINs lock that person for 15 minutes. Only someone signed in to the same shop
-- (the shop device) can check a PIN. Returns no hash, only yes/no, the role and the lock time.
create or replace function public.staff_check_pin(p_staff uuid, p_pin text) returns jsonb
language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare s public.staff; v_ok boolean;
begin
  select * into s from public.staff where id = p_staff for update;
  if not found or not s.active then raise exception 'not_found' using errcode = 'P0002'; end if;
  if public.my_role_in(s.company_id) is null then raise exception 'not_allowed' using errcode = '42501'; end if;
  if s.pin_locked_until is not null and s.pin_locked_until > now() then
    return jsonb_build_object('ok', false, 'locked_until', s.pin_locked_until);
  end if;
  if s.pin_hash is null then return jsonb_build_object('ok', false, 'reason', 'no_pin'); end if;
  v_ok := extensions.crypt(coalesce(p_pin, ''), s.pin_hash) = s.pin_hash;
  if v_ok then
    update public.staff set pin_failed = 0, pin_locked_until = null where id = s.id and (pin_failed <> 0 or pin_locked_until is not null);
    return jsonb_build_object('ok', true, 'role', s.role, 'name', s.name, 'staff_id', s.id);
  end if;
  if s.pin_failed + 1 >= 5 then
    update public.staff set pin_failed = 0, pin_locked_until = now() + interval '15 minutes' where id = s.id;
    return jsonb_build_object('ok', false, 'locked_until', now() + interval '15 minutes');
  end if;
  update public.staff set pin_failed = s.pin_failed + 1 where id = s.id;
  return jsonb_build_object('ok', false, 'tries_left', 5 - (s.pin_failed + 1));
end $$;

-- ---------------------------------------------------------------- the shop's data from the POS app
-- One row per thing the app keeps (a bill, a dish, a table, the settings...). The app sends changes with the
-- version it started from; if someone else changed the row first, the server refuses and sends back its copy
-- (no silent overwrite). Every change to bills and settings is kept in pos_record_history.
create table if not exists public.pos_records (
  company_id uuid not null references public.companies(id) on delete cascade,
  kind text not null check (kind in ('settings','item','category','table','area','order','customer','expense','stock',
                                     'staffapp','audit','errlog','shift','counter','report')),
  id text not null check (char_length(id) between 1 and 80),
  data jsonb not null check (pg_column_size(data) <= 262144),
  version integer not null default 1 check (version >= 1),
  deleted boolean not null default false,
  updated_at timestamptz not null default now(),
  updated_by uuid,
  device text check (device is null or char_length(device) <= 80),
  primary key (company_id, kind, id));
create index if not exists pos_records_pull on public.pos_records (company_id, updated_at);
-- Two devices can never save the same bill number.
create unique index if not exists pos_records_invoice_no on public.pos_records (company_id, (data ->> 'invoiceNo'))
  where kind = 'order' and coalesce(data ->> 'invoiceNo', '') <> '';

create table if not exists public.pos_record_history (
  hid bigint generated always as identity primary key,
  company_id uuid not null references public.companies(id) on delete cascade,
  kind text not null, id text not null, version integer not null, data jsonb not null, deleted boolean not null,
  changed_at timestamptz not null default now(), changed_by uuid);
create index if not exists pos_record_history_rec on public.pos_record_history (company_id, kind, id);

create or replace function public.tg_pos_history() returns trigger
language plpgsql security definer set search_path = public, pg_temp as $$
begin
  if old.kind in ('order','settings','item','customer','expense','stock','staffapp','counter') then
    insert into public.pos_record_history (company_id, kind, id, version, data, deleted, changed_at, changed_by)
    values (old.company_id, old.kind, old.id, old.version, old.data, old.deleted, now(), auth.uid());
  end if;
  return new;
end $$;
drop trigger if exists pos_history on public.pos_records;
create trigger pos_history before update on public.pos_records for each row execute function public.tg_pos_history();

alter table public.pos_records enable row level security;
alter table public.pos_record_history enable row level security;
drop policy if exists pos_records_read on public.pos_records;
create policy pos_records_read on public.pos_records for select to authenticated
  using (company_id in (select public.my_company_ids()));
drop policy if exists pos_history_read on public.pos_record_history;
create policy pos_history_read on public.pos_record_history for select to authenticated
  using (public.is_manager_of(company_id));
revoke all on public.pos_records, public.pos_record_history from anon, authenticated;
grant select on public.pos_records, public.pos_record_history to authenticated;

-- Which kinds each role may change.
create or replace function public.pos_kind_allowed(p_role text, p_kind text) returns boolean
language sql immutable set search_path = pg_temp as $$
  select case
    when p_role in ('owner','manager') then true
    when p_role = 'cashier' then p_kind in ('order','customer','expense','audit','errlog','shift','counter')
    when p_role = 'waiter'  then p_kind in ('order','audit','errlog','counter')
    when p_role = 'kitchen' then p_kind in ('order','audit','errlog')
    else false end
$$;

-- Save changes from the app. p_changes: [{kind, id, data, deleted, base_version}], at most 500 per call.
create or replace function public.pos_push(p_company uuid, p_changes jsonb, p_device text default null) returns jsonb
language plpgsql security definer set search_path = public, pg_temp as $$
declare
  v_role text := public.my_role_in(p_company);
  c jsonb; r public.pos_records; v_kind text; v_id text; v_base int; v_del boolean; v_data jsonb;
  applied jsonb := '[]'::jsonb; conflicts jsonb := '[]'::jsonb; refused jsonb := '[]'::jsonb;
begin
  if v_role is null then raise exception 'not_allowed' using errcode = '42501'; end if;
  if not public.company_active(p_company) then raise exception 'plan_ended: the plan has ended, data is read only' using errcode = '42501'; end if;
  if jsonb_typeof(p_changes) <> 'array' or jsonb_array_length(p_changes) > 500 then
    raise exception 'invalid_input: send 1 to 500 changes' using errcode = '22023';
  end if;
  for c in select * from jsonb_array_elements(p_changes) loop
    v_kind := c ->> 'kind'; v_id := c ->> 'id'; v_base := coalesce((c ->> 'base_version')::int, 0);
    v_del := coalesce((c ->> 'deleted')::boolean, false); v_data := coalesce(c -> 'data', '{}'::jsonb);
    if not public.pos_kind_allowed(v_role, v_kind) then
      refused := refused || jsonb_build_object('kind', v_kind, 'id', v_id, 'reason', 'role'); continue;
    end if;
    select * into r from public.pos_records where company_id = p_company and kind = v_kind and id = v_id for update;
    if not found then
      if v_base <> 0 then
        conflicts := conflicts || jsonb_build_object('kind', v_kind, 'id', v_id, 'server_version', null); continue;
      end if;
      insert into public.pos_records (company_id, kind, id, data, version, deleted, updated_by, device)
      values (p_company, v_kind, v_id, v_data, 1, v_del, auth.uid(), left(p_device, 80));
      applied := applied || jsonb_build_object('kind', v_kind, 'id', v_id, 'version', 1);
      continue;
    end if;
    if r.version <> v_base then
      conflicts := conflicts || jsonb_build_object('kind', v_kind, 'id', v_id, 'server_version', r.version, 'server_data', r.data, 'server_deleted', r.deleted);
      continue;
    end if;
    -- Bills: a bill number never changes once given, and a numbered bill is never deleted (cancel it instead).
    if v_kind = 'order' and coalesce(r.data ->> 'invoiceNo', '') <> '' then
      if v_del or coalesce(v_data ->> 'invoiceNo', '') <> r.data ->> 'invoiceNo' then
        refused := refused || jsonb_build_object('kind', v_kind, 'id', v_id, 'reason', 'bill_number_locked'); continue;
      end if;
    end if;
    -- The activity log only grows.
    if v_kind = 'audit' then
      refused := refused || jsonb_build_object('kind', v_kind, 'id', v_id, 'reason', 'audit_is_append_only'); continue;
    end if;
    update public.pos_records set data = v_data, deleted = v_del, version = r.version + 1, updated_at = now(),
      updated_by = auth.uid(), device = left(p_device, 80)
    where company_id = p_company and kind = v_kind and id = v_id;
    applied := applied || jsonb_build_object('kind', v_kind, 'id', v_id, 'version', r.version + 1);
  end loop;
  return jsonb_build_object('applied', applied, 'conflicts', conflicts, 'refused', refused, 'server_time', now());
end $$;

-- ---------------------------------------------------------------- plans and the KIRO admin area
insert into public.plans (code, name, price_paise_monthly, max_counters, is_placeholder)
values ('custom', 'Custom', 0, 999, true) on conflict (code) do nothing;
alter table public.subscriptions add column if not exists outlets integer not null default 1;
alter table public.subscriptions drop constraint if exists subscriptions_outlets_check;
alter table public.subscriptions add constraint subscriptions_outlets_check check (outlets between 1 and 500);

-- Admin writes and the admin view of every shop need two-step sign-in. Shop staff are unaffected.
drop policy if exists subs_admin_write on public.subscriptions;
create policy subs_admin_write on public.subscriptions for all to authenticated
  using (public.is_platform_admin_mfa()) with check (public.is_platform_admin_mfa());
drop policy if exists subs_read on public.subscriptions;
create policy subs_read on public.subscriptions for select to authenticated
  using ((company_id in (select public.my_company_ids())) or public.is_platform_admin_mfa());
drop policy if exists companies_read on public.companies;
create policy companies_read on public.companies for select to authenticated
  using (((id in (select public.my_company_ids())) and public.company_active(id)) or public.is_platform_admin_mfa());
drop policy if exists staff_read on public.staff;
create policy staff_read on public.staff for select to authenticated
  using (((company_id in (select public.my_company_ids())) and public.company_active(company_id)) or public.is_platform_admin_mfa());
drop policy if exists audit_read on public.audit_log;
create policy audit_read on public.audit_log for select to authenticated
  using (public.is_manager_of(company_id) or public.is_platform_admin_mfa());

-- Every shop with its plan and simple counts. No bill, customer or menu content.
create or replace function public.admin_list_shops() returns table (
  company_id uuid, name text, country_code text, created_at timestamptz, plan_code text, status text,
  current_period_end timestamptz, outlets integer, owner_email text, staff_count bigint, bills_count bigint, last_sync timestamptz)
language plpgsql stable security definer set search_path = public, pg_temp as $$
begin
  if not public.is_platform_admin_mfa() then raise exception 'not_allowed: KIRO admin with two-step sign-in only' using errcode = '42501'; end if;
  return query
  select c.id, c.name, c.country_code, c.created_at, s.plan_code, s.status, s.current_period_end, coalesce(s.outlets, 1),
    (select st.email from public.staff st where st.company_id = c.id and st.role = 'owner' and st.active order by st.created_at limit 1),
    (select count(*) from public.staff st where st.company_id = c.id and st.active),
    (select count(*) from public.pos_records p where p.company_id = c.id and p.kind = 'order' and coalesce(p.data ->> 'invoiceNo', '') <> ''),
    (select max(p.updated_at) from public.pos_records p where p.company_id = c.id)
  from public.companies c left join public.subscriptions s on s.company_id = c.id
  order by c.created_at desc;
end $$;

-- Change a shop's plan, status, end date and outlets. A reason is required; the change goes in the shop's audit log.
create or replace function public.admin_set_plan(p_company uuid, p_plan_code text, p_status text, p_period_end timestamptz,
                                                 p_outlets integer, p_reason text) returns void
language plpgsql security definer set search_path = public, pg_temp as $$
declare old public.subscriptions;
begin
  if not public.is_platform_admin_mfa() then raise exception 'not_allowed: KIRO admin with two-step sign-in only' using errcode = '42501'; end if;
  if char_length(btrim(coalesce(p_reason, ''))) < 3 then raise exception 'invalid_input: give a reason' using errcode = '22023'; end if;
  if p_plan_code not in ('basic','pro','custom') then raise exception 'invalid_input: plan must be basic, pro or custom' using errcode = '22023'; end if;
  if p_status not in ('trial','active','cancelled','expired','paused') then raise exception 'invalid_input: bad status' using errcode = '22023'; end if;
  if p_outlets is null or p_outlets not between 1 and 500 then raise exception 'invalid_input: outlets 1 to 500' using errcode = '22023'; end if;
  if p_plan_code <> 'custom' and p_outlets <> 1 then raise exception 'invalid_input: Basic and Pro are one outlet' using errcode = '22023'; end if;
  if p_period_end is null or p_period_end > now() + interval '5 years' then raise exception 'invalid_input: end date' using errcode = '22023'; end if;
  select * into old from public.subscriptions where company_id = p_company for update;
  if not found then
    insert into public.subscriptions (company_id, plan_code, status, current_period_end, outlets, status_changed_at)
    values (p_company, p_plan_code, p_status, p_period_end, p_outlets, now());
  else
    update public.subscriptions set plan_code = p_plan_code, status = p_status, current_period_end = p_period_end, outlets = p_outlets,
      status_changed_at = case when status <> p_status then now() else status_changed_at end, updated_at = now()
    where company_id = p_company;
  end if;
  insert into public.audit_log (company_id, actor_user_id, action, detail)
  values (p_company, auth.uid(), 'KIRO admin changed the plan',
    coalesce(old.plan_code || ' ' || old.status || ' to ' || to_char(old.current_period_end, 'YYYY-MM-DD') || ', ' || old.outlets || ' outlet(s)', 'none')
    || ' → ' || p_plan_code || ' ' || p_status || ' to ' || to_char(p_period_end, 'YYYY-MM-DD') || ', ' || p_outlets || ' outlet(s). Reason: ' || left(btrim(p_reason), 200));
end $$;

-- Support: a shop's error log only (the app stores no bill, customer or phone data in it).
drop function if exists public.admin_shop_errors(uuid);
create function public.admin_shop_errors(p_company uuid) returns table (id text, data jsonb, updated_at timestamptz)
language plpgsql volatile security definer set search_path = public, pg_temp as $$
begin
  if not public.is_platform_admin_mfa() then raise exception 'not_allowed: KIRO admin with two-step sign-in only' using errcode = '42501'; end if;
  insert into public.audit_log (company_id, actor_user_id, action, detail) values (p_company, auth.uid(), 'KIRO admin opened the error log', '');
  return query select p.id, p.data, p.updated_at from public.pos_records p
    where p.company_id = p_company and p.kind = 'errlog' order by p.updated_at desc limit 200;
end $$;

-- Execute rights: signed-in users only; never the public key.
revoke all on function public.is_owner_of(uuid), public.is_platform_admin_mfa(), public.claim_staff(), public.staff_set_pin(uuid, text),
  public.staff_check_pin(uuid, text), public.pos_push(uuid, jsonb, text), public.pos_kind_allowed(text, text),
  public.admin_list_shops(), public.admin_set_plan(uuid, text, text, timestamptz, integer, text), public.admin_shop_errors(uuid),
  public.tg_staff_guard(), public.tg_pos_history() from public, anon;
grant execute on function public.is_owner_of(uuid), public.is_platform_admin_mfa(), public.claim_staff(), public.staff_set_pin(uuid, text),
  public.staff_check_pin(uuid, text), public.pos_push(uuid, jsonb, text), public.pos_kind_allowed(text, text),
  public.admin_list_shops(), public.admin_set_plan(uuid, text, text, timestamptz, integer, text), public.admin_shop_errors(uuid) to authenticated;

-- 0022_roles_limits_devices.sql  (KIRO, 26 Dec 2026) - Phase 1 of the KIRO Global plan.
-- 1. Three new roles, each with the least it needs:
--      accountant : reads the shop's records and adds expenses. Cannot bill, take payment, or change the menu.
--      auditor    : reads only. Cannot add or change anything.
--      inventory  : records stock moves. Cannot bill or take payment.
--    The five existing roles keep exactly what they had. A role named in no rule gets nothing (least privilege).
-- 2. Plan limits are checked by the database itself, not only by the app (owner decisions 27 Nov and 9 Dec 2026):
--      Basic 3 logins and 1 location, Pro 8 logins and 1 location, Custom no login limit and its paid outlets.
--    Adding or turning on a person past the plan's logins is refused on every path (portal, app, API).
-- 3. Devices: each linked device reports when it was last seen and its app version. The owner sees the shop's linked
--    devices and the link/unlink history, and can unlink a lost phone (with a reason, in the activity log).
--    An unlinked device loses access at once: every rule checks the person's link on each request.
-- Branch-level rules come with Phase 3 (cloud sync): until then branches exist only on the devices.
-- 4. Plan features (table QR, bill QR) are decided on the server in plans.features.
-- Needs 0007, 0014, 0020, 0021. Safe to run twice.

-- ---------------------------------------------------------------- 1. roles
alter table public.staff drop constraint if exists staff_role_check;
alter table public.staff add constraint staff_role_check
  check (role in ('owner','manager','cashier','waiter','kitchen','accountant','auditor','inventory'));

-- What a role may do on the server. Unknown role or no role: nothing.
create or replace function public.role_can(p_company uuid, p_what text) returns boolean
language sql stable security definer set search_path = public, pg_temp as $$
  select coalesce(case p_what
    when 'sell'     then public.my_role_in(p_company) in ('owner','manager','cashier','waiter','kitchen')
    when 'expenses' then public.my_role_in(p_company) in ('owner','manager','cashier','waiter','kitchen','accountant')
    when 'stock'    then public.my_role_in(p_company) in ('owner','manager','cashier','waiter','kitchen','inventory')
    when 'orders'   then public.my_role_in(p_company) in ('owner','manager','cashier','waiter','kitchen')
    else false end, false) $$;
revoke all on function public.role_can(uuid, text) from public, anon;
grant execute on function public.role_can(uuid, text) to authenticated;

-- Writes to the older cloud tables now also need a role that may do that kind of work.
do $$
declare t record;
begin
  for t in select * from (values
      ('bills', 'bills_insert', 'insert', 'sell'), ('bill_lines', 'bill_lines_insert', 'insert', 'sell'),
      ('payments', 'payments_insert', 'insert', 'sell'), ('customers', 'customers_insert', 'insert', 'sell'),
      ('expenses', 'expenses_insert', 'insert', 'expenses'), ('stock_movements', 'stock_insert', 'insert', 'stock')) as x(tbl, pol, cmd, what)
  loop
    if to_regclass('public.' || t.tbl) is not null then
      execute format('drop policy if exists %I on public.%I', t.pol, t.tbl);
      execute format('create policy %I on public.%I for insert to authenticated with check ((company_id in (select public.my_company_ids())) and public.company_active(company_id) and public.role_can(company_id, %L))', t.pol, t.tbl, t.what);
    end if;
  end loop;
  if to_regclass('public.customers') is not null then
    drop policy if exists customers_update on public.customers;
    create policy customers_update on public.customers for update to authenticated
      using ((company_id in (select public.my_company_ids())) and public.company_active(company_id) and public.role_can(company_id, 'sell'))
      with check ((company_id in (select public.my_company_ids())) and public.company_active(company_id) and public.role_can(company_id, 'sell'));
  end if;
end $$;

-- Table QR (0020): only the roles that serve tables see and take customers' orders.
create or replace function public.qr_inbox(p_company uuid)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
begin
  if not public.role_can(p_company, 'orders') then raise exception 'not_allowed' using errcode = '42501'; end if;
  perform public.qr_expire(p_company);
  return coalesce((select jsonb_agg(jsonb_build_object('id', g.id, 'tableId', g.table_id, 'tableName', g.table_name, 'lines', g.lines,
      'totalPaise', g.total_paise, 'mode', g.mode, 'status', g.status, 'note', g.note, 'createdAt', g.created_at,
      'payment', case when p.id is null then null else jsonb_build_object('id', p.id, 'provider', p.provider, 'gatewayId',
        coalesce(p.gateway_payment_id, p.gateway_txn_id), 'method', p.method, 'mode', p.mode, 'amountPaise', p.amount_paise) end)
      order by g.created_at)
    from public.guest_orders g left join public.online_payments p on p.id = g.payment_id
   where g.company_id = p_company and g.status in ('placed','paid')), '[]'::jsonb);
end $$;
create or replace function public.qr_take(p_id uuid)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare g public.guest_orders; r text;
begin
  select * into g from public.guest_orders where id = p_id;
  if not found then raise exception 'invalid_input: order not found' using errcode = '22023'; end if;
  if not public.role_can(g.company_id, 'orders') then raise exception 'not_allowed' using errcode = '42501'; end if;
  r := public.my_role_in(g.company_id);
  if g.status = 'placed' and r = 'kitchen' then raise exception 'not_allowed: the kitchen cannot accept orders' using errcode = '42501'; end if;
  update public.guest_orders set status = 'accepted', decided_at = now(), decided_by = auth.uid()
   where id = p_id and status in ('placed','paid') returning * into g;
  if not found then return jsonb_build_object('ok', false, 'status', (select status from public.guest_orders where id = p_id)); end if;
  return jsonb_build_object('ok', true, 'id', g.id);
end $$;

-- The KIRO team can add people with the new roles too.
create or replace function public.admin_add_person(p_company uuid, p_name text, p_role text, p_mobile text, p_email text, p_reason text)
returns uuid
language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare sid uuid; v_mobile text := nullif(btrim(coalesce(p_mobile, '')), ''); v_email text := nullif(lower(btrim(coalesce(p_email, ''))), '');
begin
  perform public.portal_need(array['founder','ceo']);
  if char_length(btrim(coalesce(p_reason, ''))) < 3 then raise exception 'invalid_input: give a reason' using errcode = '22023'; end if;
  if not exists (select 1 from public.companies where id = p_company) then raise exception 'not_found: shop' using errcode = 'P0002'; end if;
  if p_role not in ('owner','manager','cashier','waiter','kitchen','accountant','auditor','inventory') then raise exception 'invalid_input: unknown role' using errcode = '22023'; end if;
  if char_length(btrim(coalesce(p_name, ''))) not between 1 and 40 then raise exception 'invalid_input: name must be 1 to 40 characters' using errcode = '22023'; end if;
  if v_mobile is not null and v_mobile !~ '^[6-9][0-9]{9}$' then raise exception 'invalid_input: mobile must be a 10-digit Indian number' using errcode = '22023'; end if;
  if v_email is not null and v_email !~ '^[^@\s]+@[^@\s]+\.[^@\s]+$' then raise exception 'invalid_input: email is not valid' using errcode = '22023'; end if;
  if v_mobile is null and v_email is null then raise exception 'invalid_input: give a mobile or an email' using errcode = '22023'; end if;
  insert into public.staff (company_id, mobile, email, name, role) values (p_company, v_mobile, v_email, btrim(p_name), p_role) returning id into sid;
  perform public.portal_log('person added', (select shop_no from public.companies where id = p_company),
    btrim(p_name) || ' (' || p_role || '). Reason: ' || left(p_reason, 200));
  return sid;
end $$;
revoke all on function public.admin_add_person(uuid, text, text, text, text, text) from public, anon;
grant execute on function public.admin_add_person(uuid, text, text, text, text, text) to authenticated;

-- ---------------------------------------------------------------- 2. plan limits
alter table public.plans add column if not exists max_logins integer;
alter table public.plans add column if not exists max_outlets integer;
alter table public.plans drop constraint if exists plans_limits_ok;
alter table public.plans add constraint plans_limits_ok check ((max_logins is null or max_logins between 1 and 10000) and (max_outlets is null or max_outlets between 1 and 500));
update public.plans set max_logins = 3, max_outlets = 1 where code = 'basic' and (max_logins is distinct from 3 or max_outlets is distinct from 1);
update public.plans set max_logins = 8, max_outlets = 1 where code = 'pro' and (max_logins is distinct from 8 or max_outlets is distinct from 1);
update public.plans set max_logins = null, max_outlets = null where code = 'custom' and (max_logins is not null or max_outlets is not null);

-- The shop's limits and what it uses. For the shop's own people and the KIRO team.
create or replace function public.plan_limits(p_company uuid) returns jsonb
language plpgsql stable security definer set search_path = public, pg_temp as $$
declare s public.subscriptions; p public.plans; n int;
begin
  if public.my_role_in(p_company) is null and not public.is_platform_admin() then raise exception 'not_allowed' using errcode = '42501'; end if;
  select * into s from public.subscriptions where company_id = p_company;
  select * into p from public.plans where code = s.plan_code;
  select count(*) into n from public.staff where company_id = p_company and active;
  return jsonb_build_object('plan', s.plan_code, 'plan_name', p.name, 'status', s.status, 'active', public.company_active(p_company),
    'max_logins', p.max_logins, 'logins_used', n,
    'max_outlets', case when s.plan_code = 'custom' then coalesce(s.outlets, 1) else p.max_outlets end);
end $$;
revoke all on function public.plan_limits(uuid) from public, anon;
grant execute on function public.plan_limits(uuid) to authenticated;

create or replace function public.tg_staff_plan_limit() returns trigger
language plpgsql security definer set search_path = public, pg_temp as $$
declare v_max int; v_name text; n int;
begin
  if not new.active then return new; end if;
  if tg_op = 'UPDATE' and old.active then return new; end if;
  select p.max_logins, p.name into v_max, v_name from public.subscriptions s join public.plans p on p.code = s.plan_code where s.company_id = new.company_id;
  if v_max is null then return new; end if;
  perform 1 from public.companies where id = new.company_id for update;   -- two adds at once cannot both pass
  select count(*) into n from public.staff where company_id = new.company_id and active and id <> new.id;
  if n >= v_max then
    raise exception 'plan_limit: the % plan allows % logins and this shop has %. Turn someone off, or move to a bigger plan.', v_name, v_max, n using errcode = '23514';
  end if;
  return new;
end $$;
revoke all on function public.tg_staff_plan_limit() from public, anon, authenticated;
drop trigger if exists staff_plan_limit on public.staff;
create trigger staff_plan_limit before insert or update of active on public.staff for each row execute function public.tg_staff_plan_limit();

-- ---------------------------------------------------------------- 3. devices
alter table public.staff add column if not exists last_seen_at timestamptz;
alter table public.staff add column if not exists device_name text;
alter table public.staff add column if not exists app_version text;
alter table public.staff drop constraint if exists staff_device_text_ok;
alter table public.staff add constraint staff_device_text_ok check (char_length(coalesce(device_name, '')) <= 60 and char_length(coalesce(app_version, '')) <= 20);
grant select (last_seen_at, device_name, app_version) on public.staff to authenticated;

-- The 0016 staff guard, unchanged except that the activity log now says "device linked" / "device unlinked" (it said
-- "login linked" for both).
create or replace function public.tg_staff_guard() returns trigger
language plpgsql security definer set search_path = public, pg_temp as $$
declare v_cid uuid := coalesce(new.company_id, old.company_id); v_left int;
begin
  -- 0016: when the whole shop is deleted (account deletion), its people go with it; the shop row is already gone.
  if tg_op = 'DELETE' and not exists (select 1 from public.companies where id = old.company_id) then return old; end if;
  if tg_op = 'UPDATE' and new.company_id is distinct from old.company_id then
    raise exception 'not_allowed: staff cannot move to another shop' using errcode = '42501';
  end if;
  if (tg_op = 'DELETE' and old.role = 'owner' and old.active)
     or (tg_op = 'UPDATE' and old.role = 'owner' and old.active and (new.role <> 'owner' or not new.active)) then
    select count(*) into v_left from public.staff where company_id = v_cid and role = 'owner' and active and id <> old.id;
    if v_left = 0 then raise exception 'last_owner: a shop must keep at least one owner' using errcode = '23514'; end if;
  end if;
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
        case when new.user_id is distinct from old.user_id then
          case when new.user_id is null then 'device unlinked' || coalesce('. Reason: ' || nullif(current_setting('kiro.reason', true), ''), '')
               when old.user_id is null then 'device linked' else 'device replaced' end end) end);
  return coalesce(new, old);
end $$;

-- A linked device says it is here (at most every 5 minutes) and which app version it runs.
create or replace function public.device_seen(p_app text, p_name text) returns void
language plpgsql volatile security definer set search_path = public, pg_temp as $$
begin
  if auth.uid() is null then return; end if;
  update public.staff set last_seen_at = now(),
         app_version = nullif(left(regexp_replace(coalesce(p_app, ''), '[^0-9A-Za-z.\-]', '', 'g'), 20), ''),
         device_name = nullif(left(regexp_replace(btrim(coalesce(p_name, '')), '[\u0000-\u001f<>]', '', 'g'), 60), '')
   where user_id = auth.uid() and active and (last_seen_at is null or last_seen_at < now() - interval '5 minutes');
end $$;
revoke all on function public.device_seen(text, text) from public, anon;
grant execute on function public.device_seen(text, text) to authenticated;

-- The owner's view: every linked device in the shop, and the last 30 days of link/unlink history.
create or replace function public.shop_devices(p_company uuid) returns jsonb
language plpgsql stable security definer set search_path = public, pg_temp as $$
begin
  if coalesce(public.my_role_in(p_company), '') not in ('owner','manager') then raise exception 'not_allowed: only the owner or a manager' using errcode = '42501'; end if;
  return jsonb_build_object(
    'devices', coalesce((select jsonb_agg(jsonb_build_object('staff_id', s.id, 'name', s.name, 'role', s.role, 'last_seen_at', s.last_seen_at,
        'device_name', s.device_name, 'app_version', s.app_version, 'this_device', s.user_id = auth.uid()) order by s.last_seen_at desc nulls last, s.name)
      from public.staff s where s.company_id = p_company and s.active and s.user_id is not null), '[]'::jsonb),
    'history', coalesce((select jsonb_agg(jsonb_build_object('at', a.at, 'detail', a.detail) order by a.at desc)
      from (select * from public.audit_log a where a.company_id = p_company and a.action = 'Staff changed' and a.detail ~ 'device (linked|unlinked|replaced)'
              and a.at > now() - interval '30 days' order by a.at desc limit 50) a), '[]'::jsonb));
end $$;
revoke all on function public.shop_devices(uuid) from public, anon;
grant execute on function public.shop_devices(uuid) to authenticated;

-- The owner unlinks a lost or old device. Not the phone they are using (that would lock them out).
create or replace function public.owner_unlink_device(p_staff uuid, p_reason text) returns jsonb
language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare s public.staff;
begin
  select * into s from public.staff where id = p_staff for update;
  if not found then raise exception 'not_found: person' using errcode = 'P0002'; end if;
  if coalesce(public.my_role_in(s.company_id), '') <> 'owner' then raise exception 'not_allowed: only the owner can unlink a device' using errcode = '42501'; end if;
  if char_length(btrim(coalesce(p_reason, ''))) < 3 then raise exception 'invalid_input: give a short reason' using errcode = '22023'; end if;
  if s.user_id is null then return jsonb_build_object('ok', false, 'error', 'This person has no linked device.'); end if;
  if s.user_id = auth.uid() then raise exception 'not_allowed: you cannot unlink the phone you are using' using errcode = '42501'; end if;
  perform set_config('kiro.reason', left(btrim(p_reason), 200), true);
  update public.staff set user_id = null where id = p_staff;
  update public.device_invites set cancelled_at = now() where staff_id = p_staff and used_at is null and cancelled_at is null;
  return jsonb_build_object('ok', true);
end $$;
revoke all on function public.owner_unlink_device(uuid, text) from public, anon;
grant execute on function public.owner_unlink_device(uuid, text) to authenticated;

-- ---------------------------------------------------------------- 4. plan features, decided on the server
-- Which plan includes which extra feature lives in ONE place: plans.features. The KIRO team can move a feature between
-- plans without an app release, and every phone and server rule follows at once.
-- KIRO decision 26 Dec 2026 (owner: "do which is correct for a large number of users"): Basic is the counter plan,
-- so Table QR ordering and Bill QR with tips are in Pro and Custom.
alter table public.plans add column if not exists features text[] not null default '{}';
update public.plans set features = array['table_qr','bill_qr'] where code in ('pro','custom') and not (features @> array['table_qr','bill_qr']);

create or replace function public.plan_has(p_company uuid, p_feature text) returns boolean
language sql stable security definer set search_path = public, pg_temp as $$
  select exists (select 1 from public.subscriptions s join public.plans p on p.code = s.plan_code
                  where s.company_id = p_company and p_feature = any (p.features)) and public.company_active(p_company) $$;
revoke all on function public.plan_has(uuid, text) from public, anon;
grant execute on function public.plan_has(uuid, text) to authenticated;

-- plan_limits also lists the plan's features, so the app shows the right screens.
create or replace function public.plan_limits(p_company uuid) returns jsonb
language plpgsql stable security definer set search_path = public, pg_temp as $$
declare s public.subscriptions; p public.plans; n int;
begin
  if public.my_role_in(p_company) is null and not public.is_platform_admin() then raise exception 'not_allowed' using errcode = '42501'; end if;
  select * into s from public.subscriptions where company_id = p_company;
  select * into p from public.plans where code = s.plan_code;
  select count(*) into n from public.staff where company_id = p_company and active;
  return jsonb_build_object('plan', s.plan_code, 'plan_name', p.name, 'status', s.status, 'active', public.company_active(p_company),
    'max_logins', p.max_logins, 'logins_used', n,
    'max_outlets', case when s.plan_code = 'custom' then coalesce(s.outlets, 1) else p.max_outlets end,
    'features', to_jsonb(coalesce(p.features, '{}')));
end $$;

-- Turning table QR on, a customer's QR order, and a new bill QR all need the plan to include it.
create or replace function public.tg_plan_feature() returns trigger
language plpgsql security definer set search_path = public, pg_temp as $$
declare v_feat text := tg_argv[0]; v_name text := tg_argv[1];
begin
  if tg_table_name = 'qr_shops' then
    if not (to_jsonb(new) ->> 'enabled')::boolean then return new; end if;   -- switching it off is always allowed
  end if;
  if not public.plan_has(new.company_id, v_feat) then
    raise exception 'plan_feature: % is in the Pro plan. Move to Pro to use it.', v_name using errcode = '42501';
  end if;
  return new;
end $$;
revoke all on function public.tg_plan_feature() from public, anon, authenticated;
drop trigger if exists qr_shops_plan on public.qr_shops;
create trigger qr_shops_plan before insert or update of enabled on public.qr_shops for each row execute function public.tg_plan_feature('table_qr', 'Table QR ordering');
drop trigger if exists guest_orders_plan on public.guest_orders;
create trigger guest_orders_plan before insert on public.guest_orders for each row execute function public.tg_plan_feature('table_qr', 'Table QR ordering');
drop trigger if exists bill_qrs_plan on public.bill_qrs;
create trigger bill_qrs_plan before insert on public.bill_qrs for each row execute function public.tg_plan_feature('bill_qr', 'Bill QR with tips');

-- A shop whose plan no longer includes table QR shows customers "not taking orders by QR" instead of a menu.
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
    'table', t.name, 'area', t.area, 'mode', s.mode, 'menu', s.menu, 'provider', v_provider);
end $$;

-- 0038_inventory_ledger.sql  (KIRO, 1 Jan 2027). Safe to run twice. Needs 0022 (role_can) and 0007 (audit_log).
-- Phase 1 of the roadmap: one central stock record and recipes.
--
-- Why: today each stock item's quantity is one number that every device overwrites, so two devices changing it at
-- the same time can lose a change, and only bar bottles come off stock by themselves. Here stock is a LEDGER:
--   * inv_items    what the shop keeps (unit, low level, target level, average cost). No quantity column.
--   * inv_moves    every change, append-only: stock in, take-out (waste, used, given), count, sale, sale reversed.
--                  Stock on hand = the sum of an item's moves. Nothing is ever overwritten, so nothing is lost.
--   * inv_recipes  dish (and size) -> stock items and the amount one serving uses.
--   * inv_bills    one row per bill whose stock was taken off, so a bill is deducted ONCE however often it is sent.
-- Units: quantities are thousandths of the item's unit (2.5 kg = 2500 when the unit is kg), as the app already uses.
-- Money: paise. Average cost: paise per 1 whole unit (per kg, per litre, per piece).
-- Rules:
--   * Devices send stock in / take-out / count as moves with their own id; sending the same move twice adds it once.
--   * A count sends the amount counted; the server works out the difference from the true total at that moment.
--   * Sales are never sent as moves: inv_sell(bill) takes each dish's recipe off once; inv_unsell puts it back once.
--   * When a bill is settled (paid or put on credit) the app calls inv_sell (owner default, 1 Jan 2027).
--     A pay-first QR order is settled only after the gateway confirms payment, so it follows the same rule.
--   * A dish with no recipe can still be sold; inv_sell lists it so the shop can add one (owner default).
--   * Reading stock: roles that may handle stock (role_can 'stock'). Changing items and recipes: owner or manager.
--     Recipe changes and item removals go to the audit log.
-- Nobody reads these tables directly: RLS on, no policies, only the functions below.

-- ---------- Tables ----------
create table if not exists public.inv_items (
  company_id   uuid not null references public.companies(id) on delete cascade,
  id           text not null check (id ~ '^[A-Za-z0-9_-]{1,64}$'),
  name         text not null check (char_length(btrim(name)) between 1 and 60),
  unit         text not null check (unit in ('kg', 'g', 'litre', 'ml', 'piece', 'packet', 'box', 'bottle', 'dozen')),
  cat          text not null default 'kitchen' check (cat in ('kitchen', 'cleaning', 'plates', 'packing', 'bar', 'other')),
  low_milli    bigint not null default 0 check (low_milli between 0 and 10000000000),
  par_milli    bigint not null default 0 check (par_milli between 0 and 10000000000),
  avg_cost     bigint not null default 0 check (avg_cost between 0 and 100000000000),   -- paise per 1 unit
  supplier     text check (supplier is null or char_length(supplier) <= 60),
  active       boolean not null default true,
  created_at   timestamptz not null default now(),
  updated_at   timestamptz not null default now(),
  primary key (company_id, id)
);

create table if not exists public.inv_moves (
  company_id    uuid not null references public.companies(id) on delete cascade,
  id            text not null check (id ~ '^[A-Za-z0-9:_-]{1,120}$'),
  item_id       text not null,
  kind          text not null check (kind in ('opening', 'in', 'out', 'count', 'sale', 'sale_back', 'given', 'recovered')),
  delta_milli   bigint not null check (delta_milli between -10000000000 and 10000000000),
  counted_milli bigint,                                   -- only for 'count': what was counted
  value_paise   bigint not null default 0 check (value_paise between 0 and 100000000000),
  why           text check (why is null or why ~ '^[a-z_]{1,20}$'),   -- take-out reason key: used, staff, wasted, expired, broken, other
  reason        text check (reason is null or char_length(reason) <= 200),
  ref           text check (ref is null or char_length(ref) <= 80),   -- the bill id for sale / sale_back
  at            timestamptz not null default now(),
  by_user       uuid,
  by_name       text check (by_name is null or char_length(by_name) <= 60),
  primary key (company_id, id),
  foreign key (company_id, item_id) references public.inv_items (company_id, id) on delete cascade
);
create index if not exists inv_moves_item on public.inv_moves (company_id, item_id, at);
create index if not exists inv_moves_at on public.inv_moves (company_id, at);

create table if not exists public.inv_recipes (
  company_id uuid not null references public.companies(id) on delete cascade,
  dish_id    text not null check (dish_id ~ '^[A-Za-z0-9_-]{1,64}$'),
  variant    text not null default '' check (char_length(variant) <= 40),
  item_id    text not null,
  qty_milli  bigint not null check (qty_milli between 1 and 1000000000),   -- per one serving, in the item's unit
  primary key (company_id, dish_id, variant, item_id),
  foreign key (company_id, item_id) references public.inv_items (company_id, id) on delete cascade
);

create table if not exists public.inv_bills (
  company_id uuid not null references public.companies(id) on delete cascade,
  bill_id    text not null check (bill_id ~ '^[A-Za-z0-9_-]{1,64}$'),
  bill_no    text check (bill_no is null or char_length(bill_no) <= 40),
  state      text not null check (state in ('sold', 'back')),
  lines      jsonb not null default '[]',
  no_recipe  jsonb not null default '[]',
  sold_at    timestamptz not null default now(),
  back_at    timestamptz,
  primary key (company_id, bill_id)
);

alter table public.inv_items   enable row level security;
alter table public.inv_moves   enable row level security;
alter table public.inv_recipes enable row level security;
alter table public.inv_bills   enable row level security;
revoke all on table public.inv_items, public.inv_moves, public.inv_recipes, public.inv_bills from public, anon, authenticated;

-- ---------- Helpers ----------
create or replace function public.inv_mgr(p_company uuid) returns boolean
language sql stable security definer set search_path = public, pg_temp as $$
  select coalesce(public.my_role_in(p_company) in ('owner', 'manager'), false) $$;
revoke all on function public.inv_mgr(uuid) from public, anon, authenticated;

create or replace function public.inv_on_hand(p_company uuid, p_item text) returns bigint
language sql stable security definer set search_path = public, pg_temp as $$
  select coalesce(sum(delta_milli), 0)::bigint from public.inv_moves where company_id = p_company and item_id = p_item $$;
revoke all on function public.inv_on_hand(uuid, text) from public, anon, authenticated;

create or replace function public.inv_my_name(p_company uuid) returns text
language sql stable security definer set search_path = public, pg_temp as $$
  select left(name, 60) from public.staff where company_id = p_company and user_id = auth.uid() and active limit 1 $$;
revoke all on function public.inv_my_name(uuid) from public, anon, authenticated;

-- ---------- Items (owner or manager) ----------
-- p_items: [{id, name, unit, cat, lowMilli, parMilli, avgCost, supplier, active}]. Upsert by id. Returns the count saved.
create or replace function public.inv_items_save(p_company uuid, p_items jsonb)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare r jsonb; n int := 0;
begin
  if not public.inv_mgr(p_company) then raise exception 'not_allowed' using errcode = '42501'; end if;
  if jsonb_typeof(p_items) <> 'array' or jsonb_array_length(p_items) > 500 then raise exception 'invalid_input: items' using errcode = '22023'; end if;
  for r in select * from jsonb_array_elements(p_items) loop
    insert into public.inv_items (company_id, id, name, unit, cat, low_milli, par_milli, avg_cost, supplier, active, updated_at)
    values (p_company, r->>'id', btrim(r->>'name'), r->>'unit', coalesce(nullif(r->>'cat', ''), 'kitchen'),
            coalesce((r->>'lowMilli')::bigint, 0), coalesce((r->>'parMilli')::bigint, 0), coalesce((r->>'avgCost')::bigint, 0),
            nullif(btrim(coalesce(r->>'supplier', '')), ''), coalesce((r->>'active')::boolean, true), now())
    on conflict (company_id, id) do update set name = excluded.name, unit = excluded.unit, cat = excluded.cat,
      low_milli = excluded.low_milli, par_milli = excluded.par_milli, supplier = excluded.supplier, active = excluded.active,
      avg_cost = case when public.inv_items.avg_cost = 0 then excluded.avg_cost else public.inv_items.avg_cost end, updated_at = now();
    n := n + 1;
  end loop;
  return jsonb_build_object('ok', true, 'saved', n);
exception when check_violation or invalid_text_representation or not_null_violation then
  raise exception 'invalid_input: a stock item has a wrong name, unit or number' using errcode = '22023';
end $$;
revoke all on function public.inv_items_save(uuid, jsonb) from public, anon;
grant execute on function public.inv_items_save(uuid, jsonb) to authenticated;

-- ---------- Moves from devices (stock in, take-out, count, given, recovered, opening) ----------
-- p_moves: [{id, itemId, kind, deltaMilli, countedMilli, valuePaise, why, reason, at}]. Same id twice = added once.
-- A count's difference is worked out here from the true total. Stock in with a value updates the average cost.
create or replace function public.inv_moves_push(p_company uuid, p_moves jsonb)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare r jsonb; v_kind text; v_item text; v_delta bigint; v_have bigint; v_val bigint; v_avg bigint; v_name text; n_new int := 0; n_old int := 0; v_at timestamptz;
begin
  if not public.role_can(p_company, 'stock') then raise exception 'not_allowed' using errcode = '42501'; end if;
  if jsonb_typeof(p_moves) <> 'array' or jsonb_array_length(p_moves) > 500 then raise exception 'invalid_input: moves' using errcode = '22023'; end if;
  v_name := public.inv_my_name(p_company);
  for r in select * from jsonb_array_elements(p_moves) loop
    v_kind := r->>'kind'; v_item := r->>'itemId';
    if v_kind not in ('opening', 'in', 'out', 'count', 'given', 'recovered') then raise exception 'invalid_input: move kind' using errcode = '22023'; end if;
    if coalesce(r->>'id', '') !~ '^[A-Za-z0-9_-]{1,64}$' then raise exception 'invalid_input: move id' using errcode = '22023'; end if;
    if exists (select 1 from public.inv_moves where company_id = p_company and id = r->>'id') then n_old := n_old + 1; continue; end if;
    perform pg_advisory_xact_lock(hashtextextended('kiro-inv:' || p_company::text || ':' || coalesce(v_item, ''), 0));
    select avg_cost into v_avg from public.inv_items where company_id = p_company and id = v_item;
    if not found then raise exception 'invalid_input: stock item not found' using errcode = '22023'; end if;
    v_have := public.inv_on_hand(p_company, v_item);
    v_at := least(coalesce((r->>'at')::timestamptz, now()), now());
    if v_kind = 'count' then
      if (r->>'countedMilli') is null or (r->>'countedMilli')::bigint < 0 then raise exception 'invalid_input: count' using errcode = '22023'; end if;
      v_delta := (r->>'countedMilli')::bigint - v_have;
    else
      v_delta := coalesce((r->>'deltaMilli')::bigint, 0);
      if v_kind in ('in', 'opening', 'recovered') and v_delta <= 0 then raise exception 'invalid_input: stock in must be more than zero' using errcode = '22023'; end if;
      if v_kind in ('out', 'given') and v_delta >= 0 then raise exception 'invalid_input: take-out must be less than zero' using errcode = '22023'; end if;
    end if;
    v_val := greatest(coalesce((r->>'valuePaise')::bigint, 0), 0);
    if v_kind <> 'in' or v_val = 0 then v_val := round(abs(v_delta)::numeric * v_avg / 1000)::bigint; end if;
    insert into public.inv_moves (company_id, id, item_id, kind, delta_milli, counted_milli, value_paise, why, reason, at, by_user, by_name)
    values (p_company, r->>'id', v_item, v_kind, v_delta, case when v_kind = 'count' then (r->>'countedMilli')::bigint end, v_val,
            nullif(r->>'why', ''), left(nullif(btrim(coalesce(r->>'reason', '')), ''), 200), v_at, auth.uid(), v_name);
    -- Weighted average cost on stock in with a price: (old stock x old average + money paid) / new stock.
    if v_kind in ('in', 'opening') and coalesce((r->>'valuePaise')::bigint, 0) > 0 then
      update public.inv_items set avg_cost = round(((greatest(v_have, 0)::numeric * avg_cost / 1000) + (r->>'valuePaise')::bigint) * 1000
                                                  / nullif(greatest(v_have, 0) + v_delta, 0))::bigint, updated_at = now()
       where company_id = p_company and id = v_item;
    end if;
    n_new := n_new + 1;
  end loop;
  return jsonb_build_object('ok', true, 'added', n_new, 'already', n_old);
exception when check_violation or invalid_text_representation or invalid_datetime_format or datetime_field_overflow or numeric_value_out_of_range then
  raise exception 'invalid_input: a stock change has a wrong number or date' using errcode = '22023';
end $$;
revoke all on function public.inv_moves_push(uuid, jsonb) from public, anon;
grant execute on function public.inv_moves_push(uuid, jsonb) to authenticated;

-- ---------- Recipes (owner or manager) ----------
-- Replaces one dish's recipe (for one size; '' = every size without its own recipe). p_lines: [{itemId, qtyMilli}], [] clears.
create or replace function public.inv_recipe_set(p_company uuid, p_dish text, p_variant text, p_lines jsonb, p_dish_name text default null)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare r jsonb; v_var text := left(btrim(coalesce(p_variant, '')), 40); n int := 0;
begin
  if not public.inv_mgr(p_company) then raise exception 'not_allowed' using errcode = '42501'; end if;
  if coalesce(p_dish, '') !~ '^[A-Za-z0-9_-]{1,64}$' or jsonb_typeof(p_lines) <> 'array' or jsonb_array_length(p_lines) > 60 then
    raise exception 'invalid_input: recipe' using errcode = '22023'; end if;
  delete from public.inv_recipes where company_id = p_company and dish_id = p_dish and variant = v_var;
  for r in select * from jsonb_array_elements(p_lines) loop
    if not exists (select 1 from public.inv_items where company_id = p_company and id = r->>'itemId') then
      raise exception 'invalid_input: a recipe line uses a stock item that does not exist' using errcode = '22023'; end if;
    insert into public.inv_recipes (company_id, dish_id, variant, item_id, qty_milli)
    values (p_company, p_dish, v_var, r->>'itemId', (r->>'qtyMilli')::bigint)
    on conflict (company_id, dish_id, variant, item_id) do update set qty_milli = public.inv_recipes.qty_milli + excluded.qty_milli;
    n := n + 1;
  end loop;
  insert into public.audit_log (company_id, actor_user_id, action, detail)
  values (p_company, auth.uid(), 'Recipe changed', left(coalesce(nullif(btrim(p_dish_name), ''), p_dish) || case when v_var <> '' then ' (' || v_var || ')' else '' end
          || ': ' || n || ' stock item' || case when n = 1 then '' else 's' end, 200));
  return jsonb_build_object('ok', true, 'lines', n);
exception when check_violation or invalid_text_representation or numeric_value_out_of_range then
  raise exception 'invalid_input: a recipe amount is wrong' using errcode = '22023';
end $$;
revoke all on function public.inv_recipe_set(uuid, text, text, jsonb, text) from public, anon;
grant execute on function public.inv_recipe_set(uuid, text, text, jsonb, text) to authenticated;

-- ---------- Sell: take a settled bill's recipes off stock, once ----------
-- p_lines: [{dishId, variant, qty}] (qty may be a fraction for dishes sold by weight, at most 3 decimals).
-- A size without its own recipe uses the dish's '' recipe. Returns the dishes that have no recipe at all.
create or replace function public.inv_sell(p_company uuid, p_bill text, p_bill_no text, p_lines jsonb)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare b public.inv_bills; r jsonb; q numeric; v_norec jsonb := '[]'; v_name text; n int := 0; x record;
begin
  if not public.role_can(p_company, 'sell') then raise exception 'not_allowed' using errcode = '42501'; end if;
  if coalesce(p_bill, '') !~ '^[A-Za-z0-9_-]{1,64}$' or jsonb_typeof(p_lines) <> 'array' or jsonb_array_length(p_lines) > 300 then
    raise exception 'invalid_input: bill' using errcode = '22023'; end if;
  perform pg_advisory_xact_lock(hashtextextended('kiro-inv-bill:' || p_company::text || ':' || p_bill, 0));
  select * into b from public.inv_bills where company_id = p_company and bill_id = p_bill;
  if found then return jsonb_build_object('ok', true, 'again', true, 'state', b.state, 'noRecipe', b.no_recipe); end if;
  v_name := public.inv_my_name(p_company);
  for r in select * from jsonb_array_elements(p_lines) loop
    if coalesce(r->>'dishId', '') !~ '^[A-Za-z0-9_-]{1,64}$' then raise exception 'invalid_input: dish' using errcode = '22023'; end if;
    q := (r->>'qty')::numeric;
    if q is null or q <= 0 or q > 100000 then raise exception 'invalid_input: quantity' using errcode = '22023'; end if;
    if not exists (select 1 from public.inv_recipes where company_id = p_company and dish_id = r->>'dishId')
       and not v_norec @> jsonb_build_array(r->>'dishId') then v_norec := v_norec || jsonb_build_array(r->>'dishId'); end if;
  end loop;
  -- One query: each line uses its size's recipe, or the dish's '' recipe when the size has none; amounts summed per item.
  for x in
    with l as (select e->>'dishId' d, left(btrim(coalesce(e->>'variant', '')), 40) v, (e->>'qty')::numeric lq from jsonb_array_elements(p_lines) e),
         lv as (select d, lq, case when exists (select 1 from public.inv_recipes r where r.company_id = p_company and r.dish_id = l.d and r.variant = l.v)
                                  then v else '' end vv from l),
         agg as (select r.item_id, round(sum(r.qty_milli * lv.lq))::bigint milli from lv
                   join public.inv_recipes r on r.company_id = p_company and r.dish_id = lv.d and r.variant = lv.vv group by r.item_id)
    select agg.item_id, agg.milli, i.avg_cost from agg join public.inv_items i on i.company_id = p_company and i.id = agg.item_id
  loop
    if x.milli <= 0 then continue; end if;
    insert into public.inv_moves (company_id, id, item_id, kind, delta_milli, value_paise, reason, ref, at, by_user, by_name)
    values (p_company, 'sale:' || p_bill || ':' || x.item_id, x.item_id, 'sale', -x.milli, round(x.milli::numeric * x.avg_cost / 1000)::bigint,
            left('Sold on bill ' || coalesce(nullif(p_bill_no, ''), p_bill), 200), p_bill, now(), auth.uid(), v_name);
    n := n + 1;
  end loop;
  insert into public.inv_bills (company_id, bill_id, bill_no, state, lines, no_recipe)
  values (p_company, p_bill, left(nullif(p_bill_no, ''), 40), 'sold', p_lines, v_norec);
  return jsonb_build_object('ok', true, 'again', false, 'items', n, 'noRecipe', v_norec);
exception when invalid_text_representation or numeric_value_out_of_range then
  raise exception 'invalid_input: a bill line has a wrong quantity' using errcode = '22023';
end $$;
revoke all on function public.inv_sell(uuid, text, text, jsonb) from public, anon;
grant execute on function public.inv_sell(uuid, text, text, jsonb) to authenticated;

-- ---------- Unsell: a cancelled or refunded bill puts its stock back, once ----------
create or replace function public.inv_unsell(p_company uuid, p_bill text, p_reason text)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare b public.inv_bills; v_name text; n int := 0; x record;
begin
  if not public.role_can(p_company, 'sell') then raise exception 'not_allowed' using errcode = '42501'; end if;
  if coalesce(p_bill, '') !~ '^[A-Za-z0-9_-]{1,64}$' then raise exception 'invalid_input: bill' using errcode = '22023'; end if;
  perform pg_advisory_xact_lock(hashtextextended('kiro-inv-bill:' || p_company::text || ':' || p_bill, 0));
  select * into b from public.inv_bills where company_id = p_company and bill_id = p_bill;
  if not found then return jsonb_build_object('ok', true, 'state', 'none'); end if;   -- never taken off: nothing to put back
  if b.state = 'back' then return jsonb_build_object('ok', true, 'again', true, 'state', 'back'); end if;
  v_name := public.inv_my_name(p_company);
  for x in select item_id, delta_milli, value_paise from public.inv_moves where company_id = p_company and ref = p_bill and kind = 'sale' loop
    insert into public.inv_moves (company_id, id, item_id, kind, delta_milli, value_paise, reason, ref, at, by_user, by_name)
    values (p_company, 'back:' || p_bill || ':' || x.item_id, x.item_id, 'sale_back', -x.delta_milli, x.value_paise,
            left('Put back: ' || coalesce(nullif(btrim(p_reason), ''), 'bill cancelled') || ' (' || coalesce(b.bill_no, p_bill) || ')', 200), p_bill, now(), auth.uid(), v_name)
    on conflict (company_id, id) do nothing;
    n := n + 1;
  end loop;
  update public.inv_bills set state = 'back', back_at = now() where company_id = p_company and bill_id = p_bill;
  return jsonb_build_object('ok', true, 'again', false, 'state', 'back', 'items', n);
end $$;
revoke all on function public.inv_unsell(uuid, text, text) from public, anon;
grant execute on function public.inv_unsell(uuid, text, text) to authenticated;

-- ---------- Read: stock levels, recipes, moves ----------
create or replace function public.inv_levels(p_company uuid)
returns jsonb language plpgsql stable security definer set search_path = public, pg_temp as $$
begin
  if not public.role_can(p_company, 'stock') then raise exception 'not_allowed' using errcode = '42501'; end if;
  return jsonb_build_object('canEdit', public.inv_mgr(p_company), 'at', now(), 'items', coalesce((
    select jsonb_agg(jsonb_build_object('id', i.id, 'name', i.name, 'unit', i.unit, 'cat', i.cat, 'lowMilli', i.low_milli, 'parMilli', i.par_milli,
        'avgCost', i.avg_cost, 'supplier', i.supplier, 'active', i.active, 'qtyMilli', coalesce(m.q, 0),
        'valuePaise', round(greatest(coalesce(m.q, 0), 0)::numeric * i.avg_cost / 1000)::bigint,
        'state', case when coalesce(m.q, 0) <= 0 then 'out' when i.low_milli > 0 and coalesce(m.q, 0) <= i.low_milli then 'low' else 'ok' end) order by i.name)
    from public.inv_items i left join (select item_id, sum(delta_milli) q from public.inv_moves where company_id = p_company group by item_id) m on m.item_id = i.id
    where i.company_id = p_company), '[]'::jsonb));
end $$;
revoke all on function public.inv_levels(uuid) from public, anon;
grant execute on function public.inv_levels(uuid) to authenticated;

create or replace function public.inv_recipes_get(p_company uuid)
returns jsonb language plpgsql stable security definer set search_path = public, pg_temp as $$
begin
  if not public.role_can(p_company, 'stock') then raise exception 'not_allowed' using errcode = '42501'; end if;
  return coalesce((select jsonb_agg(jsonb_build_object('dishId', dish_id, 'variant', variant, 'itemId', item_id, 'qtyMilli', qty_milli) order by dish_id, variant, item_id)
    from public.inv_recipes where company_id = p_company), '[]'::jsonb);
end $$;
revoke all on function public.inv_recipes_get(uuid) from public, anon;
grant execute on function public.inv_recipes_get(uuid) to authenticated;

create or replace function public.inv_moves_get(p_company uuid, p_item text, p_limit int default 100)
returns jsonb language plpgsql stable security definer set search_path = public, pg_temp as $$
begin
  if not public.role_can(p_company, 'stock') then raise exception 'not_allowed' using errcode = '42501'; end if;
  return coalesce((select jsonb_agg(x order by (x->>'at') desc) from (
    select jsonb_build_object('id', id, 'itemId', item_id, 'kind', kind, 'deltaMilli', delta_milli, 'countedMilli', counted_milli, 'valuePaise', value_paise,
           'why', why, 'reason', reason, 'ref', ref, 'at', at, 'by', by_name) x
      from public.inv_moves where company_id = p_company and (p_item is null or item_id = p_item)
     order by at desc limit least(greatest(coalesce(p_limit, 100), 1), 500)) s), '[]'::jsonb);
end $$;
revoke all on function public.inv_moves_get(uuid, text, int) from public, anon;
grant execute on function public.inv_moves_get(uuid, text, int) to authenticated;

-- ---------- Report: use, waste, bought, days left, cost per dish ----------
-- Between two dates (inclusive, India time). "Days left" = stock on hand / average daily use over the last 7 days.
create or replace function public.inv_report(p_company uuid, p_from date, p_to date)
returns jsonb language plpgsql stable security definer set search_path = public, pg_temp as $$
declare v_from timestamptz; v_to timestamptz;
begin
  if not public.role_can(p_company, 'stock') then raise exception 'not_allowed' using errcode = '42501'; end if;
  if p_from is null or p_to is null or p_to < p_from or p_to - p_from > 366 then raise exception 'invalid_input: dates' using errcode = '22023'; end if;
  v_from := (p_from::timestamp) at time zone 'Asia/Kolkata'; v_to := ((p_to + 1)::timestamp) at time zone 'Asia/Kolkata';
  return jsonb_build_object(
    'items', coalesce((select jsonb_agg(jsonb_build_object('id', i.id, 'name', i.name, 'unit', i.unit,
        'soldMilli', coalesce(p.sold, 0), 'wasteMilli', coalesce(p.waste, 0), 'usedMilli', coalesce(p.used, 0), 'boughtMilli', coalesce(p.bought, 0),
        'boughtPaise', coalesce(p.bought_v, 0), 'wastePaise', coalesce(p.waste_v, 0), 'usedPaise', coalesce(p.used_v, 0),
        'qtyMilli', coalesce(h.q, 0),
        'daysLeft', case when coalesce(w.use7, 0) > 0 then round(greatest(coalesce(h.q, 0), 0)::numeric / (w.use7 / 7.0), 1) end) order by i.name)
      from public.inv_items i
      left join (select item_id,
          sum(case when kind in ('sale', 'sale_back') then -delta_milli else 0 end) sold,
          sum(case when kind = 'out' and why in ('wasted', 'expired', 'broken', 'waste') then -delta_milli else 0 end) waste,
          sum(case when kind in ('out', 'given') and coalesce(why, '') not in ('wasted', 'expired', 'broken', 'waste') then -delta_milli else 0 end) used,
          sum(case when kind = 'in' then delta_milli else 0 end) bought,
          sum(case when kind = 'in' then value_paise else 0 end) bought_v,
          sum(case when kind = 'out' and why in ('wasted', 'expired', 'broken', 'waste') then value_paise else 0 end) waste_v,
          sum(case when kind = 'sale' then value_paise when kind = 'sale_back' then -value_paise else 0 end) used_v
        from public.inv_moves where company_id = p_company and at >= v_from and at < v_to group by item_id) p on p.item_id = i.id
      left join (select item_id, sum(delta_milli) q from public.inv_moves where company_id = p_company group by item_id) h on h.item_id = i.id
      left join (select item_id, sum(-delta_milli) use7 from public.inv_moves where company_id = p_company and kind in ('sale', 'sale_back', 'out', 'given')
                   and at >= now() - interval '7 days' group by item_id) w on w.item_id = i.id
      where i.company_id = p_company), '[]'::jsonb),
    'dishCost', coalesce((select jsonb_agg(jsonb_build_object('dishId', c.dish_id, 'variant', c.variant, 'costPaise', c.cost) order by c.dish_id, c.variant)
      from (select r.dish_id, r.variant, round(sum(r.qty_milli::numeric * i.avg_cost / 1000))::bigint cost
              from public.inv_recipes r join public.inv_items i on i.company_id = r.company_id and i.id = r.item_id
             where r.company_id = p_company group by r.dish_id, r.variant) c), '[]'::jsonb),
    'bills', (select count(*) from public.inv_bills where company_id = p_company and sold_at >= v_from and sold_at < v_to and state = 'sold'));
end $$;
revoke all on function public.inv_report(uuid, date, date) from public, anon;
grant execute on function public.inv_report(uuid, date, date) to authenticated;

-- ---------- Remove an item (owner or manager): hides it; its history stays ----------
create or replace function public.inv_item_remove(p_company uuid, p_item text)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare v_name text;
begin
  if not public.inv_mgr(p_company) then raise exception 'not_allowed' using errcode = '42501'; end if;
  update public.inv_items set active = false, updated_at = now() where company_id = p_company and id = p_item returning name into v_name;
  if not found then raise exception 'invalid_input: stock item not found' using errcode = '22023'; end if;
  insert into public.audit_log (company_id, actor_user_id, action, detail) values (p_company, auth.uid(), 'Stock item removed', left(v_name, 200));
  return jsonb_build_object('ok', true);
end $$;
revoke all on function public.inv_item_remove(uuid, text) from public, anon;
grant execute on function public.inv_item_remove(uuid, text) to authenticated;

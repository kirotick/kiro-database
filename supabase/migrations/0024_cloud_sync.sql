-- 0024 Cloud sync (roadmap P0-1, 27 Dec 2026). Safe to run twice.
-- The app keeps working offline and sends its changes here when online; other devices of the same shop pull them.
-- Builds on pos_records from 0007 (one row per bill, dish, table, setting...; version numbers stop silent overwrites).
-- What this adds:
--   1. The app's own names for its lists (items, tables, reservations...) are allowed as kinds.
--   2. Which lists each role may change, for every role in 0022 (accountant, auditor, inventory too).
--   3. Bill and KOT counters merge (highest number wins) instead of clashing, because every bill on every device
--      moves them. Each device has its own bill series, so numbers never repeat.
--   4. A bill number already used by another bill is refused with a clear reason instead of failing the whole send.
--   5. pos_pull: changes since a point in time, in pages, with the next point to ask from.

-- 1. Kinds: the old fixed list, or the app's list names (letters and digits, starting with a letter).
alter table public.pos_records drop constraint if exists pos_records_kind_check;
alter table public.pos_records add constraint pos_records_kind_check check (kind ~ '^[a-zA-Z][a-zA-Z0-9]{0,31}$');

-- 2. Which kinds each role may change. Owner and manager: everything. Others: only what their work needs.
create or replace function public.pos_kind_allowed(p_role text, p_kind text) returns boolean
language sql immutable set search_path = pg_temp as $$
  select case
    when p_role in ('owner','manager') then true
    when p_role = 'cashier' then p_kind in ('order','customer','expense','audit','errlog','shift','counter','counters',
      'expenses','expensePays','shifts','attendance','attMarks','reservations','online','ledger','stockMoves')
    when p_role = 'waiter' then p_kind in ('order','audit','errlog','counter','counters','attMarks','reservations','online')
    when p_role = 'kitchen' then p_kind in ('order','audit','errlog','attMarks')
    when p_role = 'accountant' then p_kind in ('audit','errlog','attMarks','expenses','expensePays','expenseCats','ledger',
      'ledgers','journal','dayCloses')
    when p_role = 'inventory' then p_kind in ('audit','errlog','attMarks','stock','stockMoves')
    when p_role = 'auditor' then p_kind in ('audit','errlog','attMarks')
    else false end
$$;

-- 3. Merge two counter records: for every number list (invoice, kot, ...) keep the higher number for each key.
create or replace function public.pos_merge_counters(a jsonb, b jsonb) returns jsonb
language sql immutable set search_path = pg_temp as $$
  select coalesce(jsonb_object_agg(g.grp, g.val), '{}'::jsonb) from (
    select grp, case
        when jsonb_typeof(coalesce(a -> grp, b -> grp)) = 'object' then (
          select coalesce(jsonb_object_agg(k, to_jsonb(greatest(
                   case when jsonb_typeof(a -> grp -> k) = 'number' then (a -> grp ->> k)::numeric end,
                   case when jsonb_typeof(b -> grp -> k) = 'number' then (b -> grp ->> k)::numeric end))), '{}'::jsonb)
          from (select jsonb_object_keys(case when jsonb_typeof(a -> grp) = 'object' then a -> grp else '{}' end) k
                union select jsonb_object_keys(case when jsonb_typeof(b -> grp) = 'object' then b -> grp else '{}' end)) ks)
        else coalesce(b -> grp, a -> grp) end val
    from (select jsonb_object_keys(coalesce(a, '{}')) grp union select jsonb_object_keys(coalesce(b, '{}'))) gs
  ) g
$$;

-- 4. Save changes from the app. p_changes: [{kind, id, data, deleted, base_version}], 1 to 500 per call.
create or replace function public.pos_push(p_company uuid, p_changes jsonb, p_device text default null) returns jsonb
language plpgsql security definer set search_path = public, pg_temp as $$
declare
  v_role text := public.my_role_in(p_company);
  c jsonb; r public.pos_records; v_kind text; v_id text; v_base int; v_del boolean; v_data jsonb; v_ver int;
  applied jsonb := '[]'::jsonb; conflicts jsonb := '[]'::jsonb; refused jsonb := '[]'::jsonb;
begin
  if v_role is null then raise exception 'not_allowed' using errcode = '42501'; end if;
  if not public.company_active(p_company) then raise exception 'plan_ended: the plan has ended, data is read only' using errcode = '42501'; end if;
  if jsonb_typeof(p_changes) <> 'array' or jsonb_array_length(p_changes) not between 1 and 500 then
    raise exception 'invalid_input: send 1 to 500 changes' using errcode = '22023';
  end if;
  for c in select * from jsonb_array_elements(p_changes) loop
    v_kind := c ->> 'kind'; v_id := c ->> 'id';
    v_base := case when (c ->> 'base_version') ~ '^\d{1,9}$' then (c ->> 'base_version')::int else 0 end;
    v_del := coalesce((c ->> 'deleted')::boolean, false); v_data := coalesce(c -> 'data', '{}'::jsonb);
    if v_kind is null or v_kind !~ '^[a-zA-Z][a-zA-Z0-9]{0,31}$' or v_id is null or char_length(v_id) not between 1 and 80
       or jsonb_typeof(v_data) not in ('object', 'array') or pg_column_size(v_data) > 262144 then
      refused := refused || jsonb_build_object('kind', v_kind, 'id', v_id, 'reason', 'invalid'); continue;
    end if;
    if not public.pos_kind_allowed(v_role, v_kind) then
      refused := refused || jsonb_build_object('kind', v_kind, 'id', v_id, 'reason', 'role'); continue;
    end if;
    begin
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
      if v_kind = 'counters' then
        -- Counters never clash: the higher number wins for each series.
        v_data := public.pos_merge_counters(r.data, v_data); v_del := false;
      elsif r.version <> v_base then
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
      if v_kind = 'counters' and r.data = v_data then
        applied := applied || jsonb_build_object('kind', v_kind, 'id', v_id, 'version', r.version, 'data', r.data); continue;
      end if;
      v_ver := r.version + 1;
      update public.pos_records set data = v_data, deleted = v_del, version = v_ver, updated_at = now(),
        updated_by = auth.uid(), device = left(p_device, 80)
      where company_id = p_company and kind = v_kind and id = v_id;
      applied := applied || case when v_kind = 'counters'
        then jsonb_build_object('kind', v_kind, 'id', v_id, 'version', v_ver, 'data', v_data)
        else jsonb_build_object('kind', v_kind, 'id', v_id, 'version', v_ver) end;
    exception when unique_violation then
      -- Another bill already has this bill number: two devices share one bill series.
      refused := refused || jsonb_build_object('kind', v_kind, 'id', v_id, 'reason', 'bill_number_taken', 'invoice_no', v_data ->> 'invoiceNo');
    end;
  end loop;
  return jsonb_build_object('applied', applied, 'conflicts', conflicts, 'refused', refused, 'server_time', now());
end $$;
revoke all on function public.pos_push(uuid, jsonb, text) from public, anon;
grant execute on function public.pos_push(uuid, jsonb, text) to authenticated;

-- 5. Changes since p_since (null = everything), oldest first, at most p_limit (1 to 1000).
-- "next" is the point to ask from next time. Rows saved in the same moment as the page's last row are all included,
-- and the app asks again from a few seconds back, so a slow save from another device is never skipped.
create or replace function public.pos_pull(p_company uuid, p_since timestamptz default null, p_limit integer default 500)
returns jsonb language plpgsql stable security definer set search_path = public, pg_temp as $$
declare v_lim int := least(greatest(coalesce(p_limit, 500), 1), 1000); v_rows jsonb; v_last timestamptz; v_more boolean;
begin
  if public.my_role_in(p_company) is null then raise exception 'not_allowed' using errcode = '42501'; end if;
  select max(updated_at) into v_last from (
    select updated_at from public.pos_records where company_id = p_company and (p_since is null or updated_at > p_since)
    order by updated_at limit v_lim) x;
  select coalesce(jsonb_agg(jsonb_build_object('kind', kind, 'id', id, 'data', data, 'version', version, 'deleted', deleted,
           'at', updated_at) order by updated_at, kind, id), '[]'::jsonb)
    into v_rows
    from public.pos_records
   where company_id = p_company and (p_since is null or updated_at > p_since) and v_last is not null and updated_at <= v_last;
  v_more := exists (select 1 from public.pos_records where company_id = p_company and updated_at > v_last);
  return jsonb_build_object('rows', v_rows, 'next', coalesce(v_last, p_since), 'more', coalesce(v_more, false), 'server_time', now());
end $$;
revoke all on function public.pos_pull(uuid, timestamptz, integer) from public, anon;
grant execute on function public.pos_pull(uuid, timestamptz, integer) to authenticated;

-- Helpers are only used inside pos_push: nobody calls them directly.
revoke all on function public.pos_merge_counters(jsonb, jsonb) from public, anon, authenticated;
revoke all on function public.pos_kind_allowed(text, text) from public, anon;

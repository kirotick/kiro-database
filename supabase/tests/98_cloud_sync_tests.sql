-- Tests for 0024_cloud_sync.sql. Fresh database after 00_stubs.sql and every migration (twice).
\set ON_ERROR_STOP on
set client_min_messages = warning;
create temp table results (n serial, name text, ok boolean, info text);
grant all on results to public; grant usage on sequence results_n_seq to public;
create or replace function pg_temp.ok(name text, cond boolean, info text default '') returns void language sql as $$ insert into results(name, ok, info) values (name, coalesce(cond,false), info) $$;
-- Runs one statement as a signed-in user (RLS on). Returns null when allowed, else the error.
create or replace function pg_temp.as_do(u text, q text) returns text language plpgsql as $$
begin
  perform set_config('request.jwt.claims', json_build_object('sub', u, 'aal', 'aal1', 'role', 'authenticated')::text, true);
  execute 'set local role authenticated';
  begin execute q; exception when others then execute 'reset role'; return sqlerrm; end;
  execute 'reset role'; return null;
end $$;
create or replace function pg_temp.as_val(u text, q text) returns jsonb language plpgsql as $$
declare r jsonb;
begin
  perform set_config('request.jwt.claims', json_build_object('sub', u, 'aal', 'aal1', 'role', 'authenticated')::text, true);
  execute 'set local role authenticated';
  begin execute q into r; exception when others then execute 'reset role'; return jsonb_build_object('error', sqlerrm); end;
  execute 'reset role'; return r;
end $$;
insert into auth.users (id, email, email_confirmed_at) select ('00000000-0000-0000-0000-0000000098' || lpad(i::text, 2, '0'))::uuid, 's' || i || '@t.in', now() from generate_series(1, 12) i;
create or replace function pg_temp.u(i int) returns text language sql as $$ select '00000000-0000-0000-0000-0000000098' || lpad(i::text, 2, '0') $$;
insert into public.companies (id, name, country_code) values ('dddddddd-0000-0000-0000-00000000000a','Sync A','IN'), ('dddddddd-0000-0000-0000-00000000000b','Sync B','IN'), ('dddddddd-0000-0000-0000-00000000000e','Ended','IN');
insert into public.plans (code, name, price_paise_monthly, max_counters) values ('pro','Pro',0,10) on conflict (code) do nothing;
insert into public.subscriptions (company_id, plan_code, status, current_period_end, outlets) values
 ('dddddddd-0000-0000-0000-00000000000a','pro','active', now() + interval '1 year', 1),
 ('dddddddd-0000-0000-0000-00000000000b','pro','active', now() + interval '1 year', 1),
 ('dddddddd-0000-0000-0000-00000000000e','pro','active', now() - interval '1 day', 1);
insert into public.staff (company_id, email, name, role, user_id) values
 ('dddddddd-0000-0000-0000-00000000000a','s1@t.in','Owner A','owner', pg_temp.u(1)::uuid),
 ('dddddddd-0000-0000-0000-00000000000a','s2@t.in','Cashier A','cashier', pg_temp.u(2)::uuid),
 ('dddddddd-0000-0000-0000-00000000000a','s3@t.in','Kitchen A','kitchen', pg_temp.u(3)::uuid),
 ('dddddddd-0000-0000-0000-00000000000a','s4@t.in','Auditor A','auditor', pg_temp.u(4)::uuid),
 ('dddddddd-0000-0000-0000-00000000000a','s5@t.in','Stock A','inventory', pg_temp.u(5)::uuid),
 ('dddddddd-0000-0000-0000-00000000000a','s6@t.in','Accounts A','accountant', pg_temp.u(6)::uuid),
 ('dddddddd-0000-0000-0000-00000000000b','s7@t.in','Owner B','owner', pg_temp.u(7)::uuid),
 ('dddddddd-0000-0000-0000-00000000000e','s8@t.in','Owner E','owner', pg_temp.u(8)::uuid);
\set A '''dddddddd-0000-0000-0000-00000000000a'''
create or replace function pg_temp.push(u int, ch text) returns jsonb language sql as $$
  select pg_temp.as_val(pg_temp.u(u), format('select public.pos_push(%L::uuid, %L::jsonb, ''dev1'')', 'dddddddd-0000-0000-0000-00000000000a', ch)) $$;
create or replace function pg_temp.pull(u int, since text default null) returns jsonb language sql as $$
  select pg_temp.as_val(pg_temp.u(u), format('select public.pos_pull(%L::uuid, %s, 1000)', 'dddddddd-0000-0000-0000-00000000000a', coalesce(quote_literal(since) || '::timestamptz', 'null'))) $$;

-- ---------- the app's list names are allowed ----------
select pg_temp.ok('owner saves a dish from the items list', jsonb_array_length(pg_temp.push(1, '[{"kind":"items","id":"i1","data":{"id":"i1","name":"Tea","pricePaise":2000},"base_version":0}]') -> 'applied') = 1);
select pg_temp.ok('owner saves a table and a reservation', jsonb_array_length(pg_temp.push(1, '[{"kind":"tables","id":"t1","data":{"id":"t1","name":"T1"},"base_version":0},{"kind":"reservations","id":"r1","data":{"id":"r1","name":"Ravi"},"base_version":0}]') -> 'applied') = 2);
select pg_temp.ok('owner saves the settings', jsonb_array_length(pg_temp.push(1, '[{"kind":"settings","id":"_","data":{"v":{"shop":{"name":"Sync A"}}},"base_version":0}]') -> 'applied') = 1);
select pg_temp.ok('MUST REFUSE: a kind with odd characters', pg_temp.push(1, '[{"kind":"items; drop","id":"x","data":{},"base_version":0}]') -> 'refused' -> 0 ->> 'reason' = 'invalid');
select pg_temp.ok('MUST REFUSE: an empty id', pg_temp.push(1, '[{"kind":"items","id":"","data":{},"base_version":0}]') -> 'refused' -> 0 ->> 'reason' = 'invalid');
select pg_temp.ok('MUST REFUSE: data that is not an object', pg_temp.push(1, '[{"kind":"items","id":"z","data":"text","base_version":0}]') -> 'refused' -> 0 ->> 'reason' = 'invalid');
select pg_temp.ok('MUST REFUSE: an empty send', pg_temp.push(1, '[]') ? 'error');
select pg_temp.ok('a bad base version counts as new, not an error', pg_temp.push(1, '[{"kind":"items","id":"i9","data":{"id":"i9"},"base_version":"abc"}]') -> 'applied' -> 0 ->> 'version' = '1');

-- ---------- roles ----------
select pg_temp.ok('cashier saves a reservation', jsonb_array_length(pg_temp.push(2, '[{"kind":"reservations","id":"r2","data":{"id":"r2"},"base_version":0}]') -> 'applied') = 1);
select pg_temp.ok('MUST REFUSE: cashier changing the menu', pg_temp.push(2, '[{"kind":"items","id":"i1","data":{"id":"i1","pricePaise":1},"base_version":1}]') -> 'refused' -> 0 ->> 'reason' = 'role');
select pg_temp.ok('MUST REFUSE: cashier changing the settings', pg_temp.push(2, '[{"kind":"settings","id":"_","data":{"v":{}},"base_version":1}]') -> 'refused' -> 0 ->> 'reason' = 'role');
select pg_temp.ok('kitchen saves a bill change', jsonb_array_length(pg_temp.push(3, '[{"kind":"order","id":"k1","data":{"status":"open"},"base_version":0}]') -> 'applied') = 1);
select pg_temp.ok('MUST REFUSE: kitchen changing reservations', pg_temp.push(3, '[{"kind":"reservations","id":"r1","data":{},"base_version":1}]') -> 'refused' -> 0 ->> 'reason' = 'role');
select pg_temp.ok('MUST REFUSE: auditor saving a bill', pg_temp.push(4, '[{"kind":"order","id":"a1","data":{},"base_version":0}]') -> 'refused' -> 0 ->> 'reason' = 'role');
select pg_temp.ok('auditor saves own attendance mark', jsonb_array_length(pg_temp.push(4, '[{"kind":"attMarks","id":"m1","data":{"id":"m1"},"base_version":0}]') -> 'applied') = 1);
select pg_temp.ok('inventory saves a stock move', jsonb_array_length(pg_temp.push(5, '[{"kind":"stockMoves","id":"sm1","data":{"id":"sm1"},"base_version":0}]') -> 'applied') = 1);
select pg_temp.ok('MUST REFUSE: inventory changing prices', pg_temp.push(5, '[{"kind":"items","id":"i1","data":{},"base_version":1}]') -> 'refused' -> 0 ->> 'reason' = 'role');
select pg_temp.ok('accountant saves a journal entry', jsonb_array_length(pg_temp.push(6, '[{"kind":"journal","id":"j1","data":{"id":"j1"},"base_version":0}]') -> 'applied') = 1);
select pg_temp.ok('MUST REFUSE: accountant saving a bill', pg_temp.push(6, '[{"kind":"order","id":"a2","data":{},"base_version":0}]') -> 'refused' -> 0 ->> 'reason' = 'role');
select pg_temp.ok('MUST REFUSE: another shop''s owner', pg_temp.push(7, '[{"kind":"items","id":"x","data":{},"base_version":0}]') ->> 'error' like '%not_allowed%');
select pg_temp.ok('MUST REFUSE: a shop whose plan ended', pg_temp.as_val(pg_temp.u(8), 'select public.pos_push(''dddddddd-0000-0000-0000-00000000000e''::uuid, ''[{"kind":"items","id":"x","data":{},"base_version":0}]''::jsonb)') ->> 'error' like '%plan_ended%');
select pg_temp.ok('MUST REFUSE: someone not signed in', pg_temp.as_val('00000000-0000-0000-0000-000000000000', 'select public.pos_push(''dddddddd-0000-0000-0000-00000000000a''::uuid, ''[{"kind":"items","id":"x","data":{},"base_version":0}]''::jsonb)') ->> 'error' like '%not_allowed%');
select pg_temp.ok('MUST REFUSE: anon cannot call pos_push at all', not has_function_privilege('anon', 'public.pos_push(uuid, jsonb, text)', 'execute'));
select pg_temp.ok('MUST REFUSE: nobody calls the counter helper directly', not has_function_privilege('anon', 'public.pos_merge_counters(jsonb, jsonb)', 'execute') and not has_function_privilege('authenticated', 'public.pos_merge_counters(jsonb, jsonb)', 'execute'));
select pg_temp.ok('MUST REFUSE: anon cannot call pos_pull at all', not has_function_privilege('anon', 'public.pos_pull(uuid, timestamptz, integer)', 'execute'));

-- ---------- versions: no silent overwrite ----------
select pg_temp.ok('owner edits the dish from version 1', pg_temp.push(1, '[{"kind":"items","id":"i1","data":{"id":"i1","name":"Tea","pricePaise":2500},"base_version":1}]') -> 'applied' -> 0 ->> 'version' = '2');
select pg_temp.ok('MUST REFUSE: an edit from an old version comes back as a conflict with the server copy',
  (select x -> 'conflicts' -> 0 ->> 'server_version' = '2' and x -> 'conflicts' -> 0 -> 'server_data' ->> 'pricePaise' = '2500'
     from (select pg_temp.push(1, '[{"kind":"items","id":"i1","data":{"id":"i1","pricePaise":1},"base_version":1}]') x) y));
select pg_temp.ok('the old edit did not change anything', (select data ->> 'pricePaise' from public.pos_records where company_id = :A and kind = 'items' and id = 'i1') = '2500');
select pg_temp.ok('a deleted dish is kept as deleted, not lost', pg_temp.push(1, '[{"kind":"items","id":"i9","data":{"id":"i9"},"deleted":true,"base_version":1}]') -> 'applied' -> 0 ->> 'version' = '2');
select pg_temp.ok('the deleted dish is still there, marked deleted', (select deleted from public.pos_records where company_id = :A and kind = 'items' and id = 'i9'));

-- ---------- counters merge, never clash ----------
select pg_temp.ok('device 1 sends its counters', jsonb_array_length(pg_temp.push(2, '[{"kind":"counters","id":"_","data":{"invoice":{"A1|2627":5},"kot":{"A1":9}},"base_version":0}]') -> 'applied') = 1);
select pg_temp.ok('device 2 sends older counters: merged, highest wins, no conflict',
  (select x -> 'conflicts' = '[]'::jsonb and x -> 'applied' -> 0 -> 'data' = '{"invoice":{"A1|2627":5,"A2|2627":3},"kot":{"A1":9,"A2":4}}'::jsonb
     from (select pg_temp.push(2, '[{"kind":"counters","id":"_","data":{"invoice":{"A1|2627":2,"A2|2627":3},"kot":{"A2":4}},"base_version":0}]') x) y));
select pg_temp.ok('a lower number never pulls a counter back', (select data -> 'invoice' ->> 'A1|2627' from public.pos_records where company_id = :A and kind = 'counters') = '5');
select pg_temp.ok('the same counters again do not make a new version', pg_temp.push(2, '[{"kind":"counters","id":"_","data":{"invoice":{"A1|2627":1}},"base_version":0}]') -> 'applied' -> 0 ->> 'version' = '2');
select pg_temp.ok('merge keeps a non-number value', public.pos_merge_counters('{"invoice":{"a":1},"note":"x"}', '{"invoice":{"a":2}}') = '{"invoice":{"a":2},"note":"x"}'::jsonb);
select pg_temp.ok('merge with nothing', public.pos_merge_counters(null, '{"kot":{"A1":1}}') = '{"kot":{"A1":1}}'::jsonb);

-- ---------- bills ----------
select pg_temp.ok('cashier saves bill A1/2627/000001', jsonb_array_length(pg_temp.push(2, '[{"kind":"order","id":"o1","data":{"invoiceNo":"A1/2627/000001","total":6800},"base_version":0}]') -> 'applied') = 1);
select pg_temp.ok('MUST REFUSE: a second bill with the same number, with a clear reason, and the rest of the send still saves',
  (select x -> 'refused' -> 0 ->> 'reason' = 'bill_number_taken' and x -> 'refused' -> 0 ->> 'invoice_no' = 'A1/2627/000001' and jsonb_array_length(x -> 'applied') = 1
     from (select pg_temp.push(2, '[{"kind":"order","id":"o2","data":{"invoiceNo":"A1/2627/000001","total":1},"base_version":0},{"kind":"order","id":"o3","data":{"total":5},"base_version":0}]') x) y));
select pg_temp.ok('the refused bill was not saved', not exists (select 1 from public.pos_records where company_id = :A and kind = 'order' and id = 'o2'));
select pg_temp.ok('MUST REFUSE: changing a bill number', pg_temp.push(2, '[{"kind":"order","id":"o1","data":{"invoiceNo":"A1/2627/000099"},"base_version":1}]') -> 'refused' -> 0 ->> 'reason' = 'bill_number_locked');
select pg_temp.ok('MUST REFUSE: deleting a numbered bill', pg_temp.push(1, '[{"kind":"order","id":"o1","data":{"invoiceNo":"A1/2627/000001"},"deleted":true,"base_version":1}]') -> 'refused' -> 0 ->> 'reason' = 'bill_number_locked');
select pg_temp.ok('a bill change is kept in history', pg_temp.push(2, '[{"kind":"order","id":"o1","data":{"invoiceNo":"A1/2627/000001","total":6800,"status":"paid"},"base_version":1}]') -> 'applied' -> 0 ->> 'version' = '2');
select pg_temp.ok('the old copy of the bill is kept in history', exists (select 1 from public.pos_record_history where company_id = :A and kind = 'order' and id = 'o1' and version = 1));
select pg_temp.ok('activity entry saves once', jsonb_array_length(pg_temp.push(2, '[{"kind":"audit","id":"au1","data":{"action":"Bill paid"},"base_version":0}]') -> 'applied') = 1);
select pg_temp.ok('MUST REFUSE: changing an activity entry', pg_temp.push(1, '[{"kind":"audit","id":"au1","data":{"action":"nothing"},"base_version":1}]') -> 'refused' -> 0 ->> 'reason' = 'audit_is_append_only');

-- ---------- pull ----------
select pg_temp.ok('pull everything returns the shop''s rows', jsonb_array_length(pg_temp.pull(2) -> 'rows') = (select count(*) from public.pos_records where company_id = :A));
select pg_temp.ok('pull includes deleted rows so other devices remove them', exists (select 1 from jsonb_array_elements(pg_temp.pull(1) -> 'rows') r where r ->> 'id' = 'i9' and (r ->> 'deleted')::boolean));
select pg_temp.ok('pull since the newest change returns nothing new', jsonb_array_length(pg_temp.pull(1, (select max(updated_at)::text from public.pos_records where company_id = :A)) -> 'rows') = 0);
select pg_temp.ok('pull since then gives back the same point to ask from', (pg_temp.pull(1, '2030-01-01T00:00:00Z') ->> 'next')::timestamptz = '2030-01-01T00:00:00Z'::timestamptz);
select pg_temp.ok('MUST REFUSE: another shop pulling shop A', pg_temp.as_val(pg_temp.u(7), 'select public.pos_pull(''dddddddd-0000-0000-0000-00000000000a''::uuid)') ->> 'error' like '%not_allowed%');
select pg_temp.ok('kitchen can pull (to see bills)', jsonb_array_length(pg_temp.pull(3) -> 'rows') > 0);
-- Paging: 30 rows saved one by one, pulled 7 at a time, every row exactly once, in order.
do $$ begin for i in 1..30 loop
  perform set_config('request.jwt.claims', json_build_object('sub', '00000000-0000-0000-0000-000000009801', 'role', 'authenticated')::text, true);
  perform public.pos_push('dddddddd-0000-0000-0000-00000000000b'::uuid, '[]'::jsonb) where false;
  insert into public.pos_records (company_id, kind, id, data, updated_at) values ('dddddddd-0000-0000-0000-00000000000b', 'items', 'p' || i, '{}', now() + (i / 3) * interval '1 second');
end loop; end $$;
create temp table seen (id text); grant all on seen to public;
do $$ declare s timestamptz := null; r jsonb; n int := 0; begin
  loop
    perform set_config('request.jwt.claims', json_build_object('sub', '00000000-0000-0000-0000-000000009807', 'role', 'authenticated')::text, true);
    r := public.pos_pull('dddddddd-0000-0000-0000-00000000000b'::uuid, s, 7);
    insert into seen select x ->> 'id' from jsonb_array_elements(r -> 'rows') x;
    s := (r ->> 'next')::timestamptz; n := n + 1;
    exit when not (r ->> 'more')::boolean or n > 20;
  end loop; end $$;
select pg_temp.ok('paging returns every row once, even rows saved in the same second', (select count(*) = 30 and count(distinct id) = 30 from seen), (select count(*)::text from seen));

select n, case when ok then 'PASS' else 'FAIL' end as result, name, info from results order by n;
select count(*) filter (where ok) || ' passed, ' || count(*) filter (where not ok) || ' failed' as summary from results;

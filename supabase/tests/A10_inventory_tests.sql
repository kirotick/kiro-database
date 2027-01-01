-- Tests for 0026_self_signup_pay.sql. Fresh database after 00_stubs.sql and every migration (twice).
\set ON_ERROR_STOP on
set client_min_messages = warning;
create temp table results (n serial, name text, ok boolean, info text);
grant all on results to public; grant usage on sequence results_n_seq to public;
create or replace function pg_temp.ok(name text, cond boolean, info text default '') returns void language sql as $$ insert into results(name, ok, info) values (name, coalesce(cond,false), info) $$;
create or replace function pg_temp.as_val(u text, q text) returns jsonb language plpgsql as $$
declare r jsonb;
begin
  perform set_config('request.jwt.claims', json_build_object('sub', u, 'aal', 'aal1', 'role', 'authenticated')::text, true);
  execute 'set local role authenticated';
  begin execute q into r; exception when others then execute 'reset role'; return jsonb_build_object('error', sqlerrm); end;
  execute 'reset role'; return r;
end $$;
create or replace function pg_temp.as_anon(q text) returns text language plpgsql as $$
begin
  execute 'set local role anon';
  begin execute q; exception when others then execute 'reset role'; return sqlerrm; end;
  execute 'reset role'; return null;
end $$;
create or replace function pg_temp.u(i int) returns text language sql as $$ select '00000000-0000-0000-0000-0000000088' || lpad(i::text, 2, '0') $$;
insert into public.plans (code, name, price_paise_monthly, max_counters) values ('pro','Pro',0,10) on conflict (code) do nothing;
insert into public.country_defaults (country_code, currency_code, currency_minor_unit, currency_symbol, locale, default_timezone, date_format, tax_system, tax_label, prices_include_tax, receipt_title, default_taxes)
values ('IN','INR',2,'₹','en-IN','Asia/Kolkata','DD/MM/YYYY','gst','GST',false,'Tax invoice','[{"name":"CGST","bp":250},{"name":"SGST","bp":250}]')
on conflict do nothing;
-- 1 new owner (confirmed), 2 not confirmed, 3 another new owner, 4 a staff-domain address, 5 a cashier elsewhere
insert into auth.users (id, email, email_confirmed_at) values
 (pg_temp.u(1)::uuid, 'Ravi@Cafe.in', now()), (pg_temp.u(2)::uuid, 'new2@t.in', null), (pg_temp.u(3)::uuid, 'new3@t.in', now()),
 (pg_temp.u(4)::uuid, 's-x@staff.kirobill.com', now()), (pg_temp.u(5)::uuid, 'cash5@t.in', now());
-- Tests for 0038 (1 Jan 2027): central stock ledger and recipes. Deducted once per bill, put back once, no lost changes.
\set P1 '''{"owner_name":"Cal","shop_name":"Call Cafe","mobile":"9876543210","outlet_type":"cafe"}'''
create temp table m1 as select pg_temp.as_val(pg_temp.u(1), 'select public.signup_create_shop(' || quote_literal(:P1) || ')') j;
grant select on m1 to public;
create or replace function pg_temp.c1() returns text language sql as $$ select j->>'company_id' from m1 $$;
insert into auth.users (id, email, email_confirmed_at) select pg_temp.u(i)::uuid, 'cal' || i || '@t.in', now() from generate_series(5, 10) i on conflict (id) do nothing;
insert into public.staff (company_id, user_id, name, role, email) values
  (pg_temp.c1()::uuid, pg_temp.u(5)::uuid, 'Mani Manager', 'manager', 'cal5@t.in'), (pg_temp.c1()::uuid, pg_temp.u(6)::uuid, 'Cash Kumar', 'cashier', 'cal6@t.in'),
  (pg_temp.c1()::uuid, pg_temp.u(7)::uuid, 'Kitchen K', 'kitchen', 'cal7@t.in'), (pg_temp.c1()::uuid, pg_temp.u(8)::uuid, 'Acc A', 'accountant', 'cal8@t.in'),
  (pg_temp.c1()::uuid, pg_temp.u(9)::uuid, 'Ravi Waiter', 'waiter', 'cal9@t.in'), (pg_temp.c1()::uuid, pg_temp.u(10)::uuid, 'Inv Isha', 'inventory', 'cal10@t.in');
update public.subscriptions set plan_code = 'pro', status = 'active', current_period_end = now() + interval '1 year' where company_id = pg_temp.c1()::uuid;
insert into public.qr_shops (company_id, enabled, mode) values (pg_temp.c1()::uuid, true, 'staff') on conflict (company_id) do update set enabled = true;
insert into public.qr_tables (company_id, table_id, name, token) values (pg_temp.c1()::uuid, 't9', 'T9', 'CALLTEST2345CALLTEST'), (pg_temp.c1()::uuid, 't5', 'T5', 'CALLFREE2345CALLFREE') on conflict do nothing;
create or replace function pg_temp.q(u int, sqltext text) returns jsonb language sql as $$ select pg_temp.as_val(pg_temp.u(u), sqltext) $$;
create or replace function pg_temp.c() returns text language sql as $$ select quote_literal(pg_temp.c1()) || '::uuid' $$;
create or replace function pg_temp.have(item text) returns bigint language sql as $$ select coalesce(sum(delta_milli), 0)::bigint from public.inv_moves where company_id = pg_temp.c1()::uuid and item_id = item $$;

-- Items
select pg_temp.ok('owner saves stock items', (pg_temp.q(1, 'select public.inv_items_save(' || pg_temp.c() || ', ''[{"id":"rice","name":"Basmati rice","unit":"kg","lowMilli":2000,"parMilli":20000},{"id":"oil","name":"Sunflower oil","unit":"litre","lowMilli":1000},{"id":"paneer","name":"Paneer","unit":"kg"}]''::jsonb)'))->>'saved' = '3');
select pg_temp.ok('MUST REFUSE: cashier cannot add or change stock items', pg_temp.q(6, 'select public.inv_items_save(' || pg_temp.c() || ', ''[{"id":"x1","name":"X","unit":"kg"}]''::jsonb)')::text like '%not_allowed%');
select pg_temp.ok('MUST REFUSE: a wrong unit', pg_temp.q(1, 'select public.inv_items_save(' || pg_temp.c() || ', ''[{"id":"x2","name":"X","unit":"tonnes"}]''::jsonb)')::text like '%invalid_input%');
select pg_temp.ok('MUST REFUSE: an empty name', pg_temp.q(1, 'select public.inv_items_save(' || pg_temp.c() || ', ''[{"id":"x3","name":"  ","unit":"kg"}]''::jsonb)')::text like '%invalid_input%');

-- Moves from devices
select pg_temp.ok('cashier adds 10 kg rice for 500 rupees', (pg_temp.q(6, 'select public.inv_moves_push(' || pg_temp.c() || ', ''[{"id":"m1","itemId":"rice","kind":"in","deltaMilli":10000,"valuePaise":50000,"reason":"Bought from Ravi Traders"}]''::jsonb)'))->>'added' = '1');
select pg_temp.ok('average cost is 50 rupees per kg', (select avg_cost = 5000 from public.inv_items where company_id = pg_temp.c1()::uuid and id = 'rice'));
create temp table dup as select pg_temp.q(6, 'select public.inv_moves_push(' || pg_temp.c() || ', ''[{"id":"m1","itemId":"rice","kind":"in","deltaMilli":10000,"valuePaise":50000}]''::jsonb)') j;
select pg_temp.ok('the same move sent twice is added once (no double stock)', (select j->>'already' = '1' from dup) and pg_temp.have('rice') = 10000);
create temp table ws as select pg_temp.q(7, 'select public.inv_moves_push(' || pg_temp.c() || ', ''[{"id":"m2","itemId":"rice","kind":"out","deltaMilli":-500,"why":"wasted","reason":"Spilled"}]''::jsonb)') j;
select pg_temp.ok('kitchen takes out 0.5 kg as waste', (select j->>'added' = '1' from ws) and pg_temp.have('rice') = 9500);
select pg_temp.ok('waste is valued at average cost (25 rupees)', (select value_paise = 2500 from public.inv_moves where company_id = pg_temp.c1()::uuid and id = 'm2'));
-- Two devices change rice "at once": both changes are kept (the old design lost one)
select pg_temp.q(6, 'select public.inv_moves_push(' || pg_temp.c() || ', ''[{"id":"dA","itemId":"rice","kind":"out","deltaMilli":-300,"why":"used"}]''::jsonb)');
select pg_temp.q(10, 'select public.inv_moves_push(' || pg_temp.c() || ', ''[{"id":"dB","itemId":"rice","kind":"in","deltaMilli":800}]''::jsonb)');
select pg_temp.ok('two devices changing the same item: both changes kept (9.5 - 0.3 + 0.8 = 10 kg)', pg_temp.have('rice') = 10000);
create temp table cnt as select pg_temp.q(10, 'select public.inv_moves_push(' || pg_temp.c() || ', ''[{"id":"m3","itemId":"rice","kind":"count","countedMilli":9000,"reason":"Weekly count"}]''::jsonb)') j;
select pg_temp.ok('a count of 9 kg records the difference from the true total (-1 kg)', (select j->>'added' = '1' from cnt)
  and pg_temp.have('rice') = 9000 and (select delta_milli = -1000 from public.inv_moves where company_id = pg_temp.c1()::uuid and id = 'm3'));
select pg_temp.q(1, 'select public.inv_moves_push(' || pg_temp.c() || ', ''[{"id":"m4","itemId":"oil","kind":"in","deltaMilli":5000,"valuePaise":75000}]''::jsonb)');
select pg_temp.ok('MUST REFUSE: a device cannot send a sale (only the server makes sales)', pg_temp.q(6, 'select public.inv_moves_push(' || pg_temp.c() || ', ''[{"id":"m5","itemId":"rice","kind":"sale","deltaMilli":-100}]''::jsonb)')::text like '%invalid_input%');
select pg_temp.ok('MUST REFUSE: stock in below zero', pg_temp.q(6, 'select public.inv_moves_push(' || pg_temp.c() || ', ''[{"id":"m6","itemId":"rice","kind":"in","deltaMilli":-100}]''::jsonb)')::text like '%invalid_input%');
select pg_temp.ok('MUST REFUSE: an item that does not exist', pg_temp.q(6, 'select public.inv_moves_push(' || pg_temp.c() || ', ''[{"id":"m7","itemId":"ghost","kind":"in","deltaMilli":100}]''::jsonb)')::text like '%invalid_input%');
select pg_temp.ok('MUST REFUSE: the accountant cannot change stock', pg_temp.q(8, 'select public.inv_moves_push(' || pg_temp.c() || ', ''[{"id":"m8","itemId":"rice","kind":"in","deltaMilli":100}]''::jsonb)')::text like '%not_allowed%');
create temp table fut as select pg_temp.q(6, 'select public.inv_moves_push(' || pg_temp.c() || ', ''[{"id":"m9","itemId":"paneer","kind":"in","deltaMilli":2000,"at":"2099-01-01T00:00:00Z"}]''::jsonb)') j;
select pg_temp.ok('a future date is stored as now', (select j->>'added' = '1' from fut)
  and (select at <= now() from public.inv_moves where company_id = pg_temp.c1()::uuid and id = 'm9'));

-- Recipes
select pg_temp.ok('manager sets the biryani recipe: 200 g rice, 20 ml oil', (pg_temp.q(5, 'select public.inv_recipe_set(' || pg_temp.c() || ', ''d-biryani'', '''', ''[{"itemId":"rice","qtyMilli":200},{"itemId":"oil","qtyMilli":20}]''::jsonb, ''Veg Biryani'')'))->>'lines' = '2');
select pg_temp.ok('a half size gets its own recipe: 100 g rice', (pg_temp.q(5, 'select public.inv_recipe_set(' || pg_temp.c() || ', ''d-biryani'', ''Half'', ''[{"itemId":"rice","qtyMilli":100}]''::jsonb, ''Veg Biryani'')'))->>'lines' = '1');
select pg_temp.ok('the recipe change is in the audit log', exists (select 1 from public.audit_log where company_id = pg_temp.c1()::uuid and action = 'Recipe changed' and detail like 'Veg Biryani (Half)%'));
select pg_temp.ok('MUST REFUSE: cashier cannot change a recipe', pg_temp.q(6, 'select public.inv_recipe_set(' || pg_temp.c() || ', ''d-biryani'', '''', ''[]''::jsonb)')::text like '%not_allowed%');
select pg_temp.ok('MUST REFUSE: a recipe with a stock item that does not exist', pg_temp.q(1, 'select public.inv_recipe_set(' || pg_temp.c() || ', ''d-x'', '''', ''[{"itemId":"ghost","qtyMilli":5}]''::jsonb)')::text like '%invalid_input%');
select pg_temp.ok('MUST REFUSE: a zero amount in a recipe', pg_temp.q(1, 'select public.inv_recipe_set(' || pg_temp.c() || ', ''d-x'', '''', ''[{"itemId":"rice","qtyMilli":0}]''::jsonb)')::text like '%invalid_input%');

-- Sell once, put back once
create temp table s1 as select pg_temp.q(9, 'select public.inv_sell(' || pg_temp.c() || ', ''bill1'', ''A-101'', ''[{"dishId":"d-biryani","variant":"","qty":2},{"dishId":"d-biryani","variant":"Half","qty":1},{"dishId":"d-biryani","variant":"Large","qty":1},{"dishId":"d-tea","qty":3}]''::jsonb)') j;
select pg_temp.ok('a waiter settles a bill: recipes come off', (select j->>'ok' = 'true' and j->>'again' = 'false' from s1), (select j::text from s1));
select pg_temp.ok('rice: 2 x 200 + 1 x 100 (Half) + 1 x 200 (Large uses the main recipe) = 700 g off', pg_temp.have('rice') = 9000 - 700);
select pg_temp.ok('oil: 3 x 20 ml off (the Half recipe has no oil)', pg_temp.have('oil') = 5000 - 60);
select pg_temp.ok('a dish with no recipe is listed, not blocked', (select j->'noRecipe' = '["d-tea"]'::jsonb from s1));
select pg_temp.ok('the sale is valued at average cost (700 g x 50 = 35 rupees)', (select value_paise = 3500 from public.inv_moves where company_id = pg_temp.c1()::uuid and id = 'sale:bill1:rice'));
create temp table s2 as select pg_temp.q(6, 'select public.inv_sell(' || pg_temp.c() || ', ''bill1'', ''A-101'', ''[{"dishId":"d-biryani","qty":2}]''::jsonb)') j;
select pg_temp.ok('the same bill sent again (another device, or a retry) is not taken off twice', (select j->>'again' = 'true' from s2) and pg_temp.have('rice') = 8300);
select pg_temp.ok('MUST REFUSE: a negative quantity', pg_temp.q(6, 'select public.inv_sell(' || pg_temp.c() || ', ''bill2'', ''A-102'', ''[{"dishId":"d-biryani","qty":-1}]''::jsonb)')::text like '%invalid_input%');
select pg_temp.ok('the refused bill left no trace', not exists (select 1 from public.inv_bills where bill_id = 'bill2'));
select pg_temp.ok('MUST REFUSE: the accountant cannot settle stock for a bill', pg_temp.q(8, 'select public.inv_sell(' || pg_temp.c() || ', ''bill3'', ''A-103'', ''[{"dishId":"d-biryani","qty":1}]''::jsonb)')::text like '%not_allowed%');
create temp table un1 as select pg_temp.q(6, 'select public.inv_unsell(' || pg_temp.c() || ', ''bill1'', ''Customer left'')') j;
select pg_temp.ok('a cancelled bill puts its stock back', (select j->>'state' = 'back' from un1) and pg_temp.have('rice') = 9000 and pg_temp.have('oil') = 5000);
create temp table un2 as select pg_temp.q(6, 'select public.inv_unsell(' || pg_temp.c() || ', ''bill1'', ''again'')') j;
select pg_temp.ok('cancelling twice puts it back once', (select j->>'again' = 'true' from un2) and pg_temp.have('rice') = 9000);
create temp table s3 as select pg_temp.q(6, 'select public.inv_sell(' || pg_temp.c() || ', ''bill1'', ''A-101'', ''[{"dishId":"d-biryani","qty":2}]''::jsonb)') j;
select pg_temp.ok('a cancelled bill cannot be taken off again', (select j->>'state' = 'back' from s3) and pg_temp.have('rice') = 9000);
select pg_temp.ok('cancelling a bill that never came off stock changes nothing', (pg_temp.q(6, 'select public.inv_unsell(' || pg_temp.c() || ', ''billX'', ''x'')'))->>'state' = 'none');
select pg_temp.q(6, 'select public.inv_sell(' || pg_temp.c() || ', ''bill4'', ''A-104'', ''[{"dishId":"d-biryani","qty":5}]''::jsonb)');

-- Levels and report
create temp table lv as select pg_temp.q(7, 'select public.inv_levels(' || pg_temp.c() || ')') j;
select pg_temp.ok('the kitchen reads stock levels: rice 8 kg, low at 2 kg = ok', exists (select 1 from jsonb_array_elements((select j->'items' from lv)) e where e->>'id' = 'rice' and (e->>'qtyMilli')::bigint = 8000 and e->>'state' = 'ok'));
select pg_temp.ok('stock value = 8 kg x 50 = 400 rupees', exists (select 1 from jsonb_array_elements((select j->'items' from lv)) e where e->>'id' = 'rice' and (e->>'valuePaise')::bigint = 40000));
select pg_temp.ok('the kitchen may not edit items (canEdit false)', (select j->>'canEdit' = 'false' from lv));
select pg_temp.ok('MUST REFUSE: the accountant cannot read stock', pg_temp.q(8, 'select public.inv_levels(' || pg_temp.c() || ')')::text like '%not_allowed%');
select pg_temp.ok('MUST REFUSE: another shop''s owner cannot read this shop''s stock', pg_temp.q(2, 'select public.inv_levels(' || pg_temp.c() || ')')::text like '%not_allowed%');
create temp table rp as select pg_temp.q(1, 'select public.inv_report(' || pg_temp.c() || ', current_date - 1, current_date + 1)') j;
select pg_temp.ok('report: rice sold 1 kg net (0.7 put back, then 1 kg on bill 4)', exists (select 1 from jsonb_array_elements((select j->'items' from rp)) e where e->>'id' = 'rice' and (e->>'soldMilli')::bigint = 1000), (select j::text from rp));
select pg_temp.ok('report: rice waste 0.5 kg worth 25 rupees', exists (select 1 from jsonb_array_elements((select j->'items' from rp)) e where e->>'id' = 'rice' and (e->>'wasteMilli')::bigint = 500 and (e->>'wastePaise')::bigint = 2500));
select pg_temp.ok('report: days left is worked out from the last 7 days', exists (select 1 from jsonb_array_elements((select j->'items' from rp)) e where e->>'id' = 'rice' and (e->>'daysLeft')::numeric > 0));
select pg_temp.ok('report: cost of one biryani = 200 g x 50 + 20 ml x 150 per litre = 13 rupees', exists (select 1 from jsonb_array_elements((select j->'dishCost' from rp)) e where e->>'dishId' = 'd-biryani' and e->>'variant' = '' and (e->>'costPaise')::bigint = 1300));
select pg_temp.ok('MUST REFUSE: a report longer than a year', pg_temp.q(1, 'select public.inv_report(' || pg_temp.c() || ', current_date - 400, current_date)')::text like '%invalid_input%');
select pg_temp.ok('move history shows who did what', (select jsonb_array_length(pg_temp.q(1, 'select public.inv_moves_get(' || pg_temp.c() || ', ''rice'', 50)')) >= 8));

-- Removing an item, and locked tables
create temp table rm as select pg_temp.q(1, 'select public.inv_item_remove(' || pg_temp.c() || ', ''paneer'')') j;
select pg_temp.ok('owner removes paneer: hidden, history kept, logged', (select j->>'ok' = 'true' from rm)
  and exists (select 1 from public.inv_moves where item_id = 'paneer') and exists (select 1 from public.audit_log where action = 'Stock item removed' and detail = 'Paneer'));
select pg_temp.ok('MUST REFUSE: nobody reads the stock tables directly', pg_temp.q(1, 'select to_jsonb(count(*)) from public.inv_moves')::text like '%permission denied%');
select pg_temp.ok('MUST REFUSE: anon cannot sell', pg_temp.as_anon('select public.inv_sell(' || pg_temp.c() || ', ''b9'', ''x'', ''[]''::jsonb)') like '%permission denied%');
select pg_temp.ok('all four tables have RLS on and no policies', (select bool_and(relrowsecurity) from pg_class where relname in ('inv_items', 'inv_moves', 'inv_recipes', 'inv_bills') and relnamespace = 'public'::regnamespace)
  and not exists (select 1 from pg_policies where tablename in ('inv_items', 'inv_moves', 'inv_recipes', 'inv_bills')));
select pg_temp.ok('stock on hand = all moves added up (in - out = on hand)', (select sum(delta_milli) from public.inv_moves where company_id = pg_temp.c1()::uuid and item_id = 'rice') = 8000);
select n, case when ok then 'PASS' else 'FAIL' end as result, name, info from results order by n;
select count(*) filter (where ok) || ' passed, ' || count(*) filter (where not ok) || ' failed' as summary from results;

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
-- Tests for 0030_biometric.sql: machines, punches, keys, who may do what.
\set P1 '''{"owner_name":"Ravi","shop_name":"Bio Cafe","mobile":"9876543210","outlet_type":"cafe"}'''
create temp table m1 as select pg_temp.as_val(pg_temp.u(1), 'select public.signup_create_shop(' || quote_literal(:P1) || ')') j;
grant select on m1 to public;
create or replace function pg_temp.c1() returns text language sql as $$ select j->>'company_id' from m1 $$;
insert into public.staff (company_id, user_id, name, role, email) values (pg_temp.c1()::uuid, pg_temp.u(5)::uuid, 'Cash', 'cashier', 'cash5@t.in');
insert into auth.users (id, email, email_confirmed_at) values (pg_temp.u(6)::uuid, 'kit6@t.in', now()) on conflict do nothing;
insert into public.staff (company_id, user_id, name, role, email) values (pg_temp.c1()::uuid, pg_temp.u(6)::uuid, 'Kit', 'kitchen', 'kit6@t.in');
create or replace function pg_temp.call(u int, q text) returns jsonb language plpgsql as $$
declare r jsonb; begin r := pg_temp.as_val(pg_temp.u(u), q)::jsonb; return r; exception when others then return jsonb_build_object('error', sqlerrm); end $$;
create or replace function pg_temp.svc(q text) returns jsonb language plpgsql as $$
declare r jsonb; begin execute 'set local role service_role'; execute q into r; execute 'reset role'; return r;
exception when others then execute 'reset role'; return jsonb_build_object('error', sqlerrm); end $$;
create temp table k as select
  pg_temp.call(1, format('select public.bio_device_add(%L::uuid, ''zk'', ''cqz7 2345'', ''Front door'')', pg_temp.c1())) zk_bad,
  pg_temp.call(1, format('select public.bio_device_add(%L::uuid, ''zk'', ''cqz72345'', ''Front door'')', pg_temp.c1())) zk,
  pg_temp.call(1, format('select public.bio_device_add(%L::uuid, ''hik'', ''DS-K1T341'', ''Kitchen face'')', pg_temp.c1())) hik;
grant select on k to public;
select pg_temp.ok('MUST REFUSE: a serial number with a space', (select zk_bad->>'error' like '%serial number%' from k), (select zk_bad::text from k));
select pg_temp.ok('owner adds a ZKTeco machine (no key: it names itself by serial number)', (select zk->>'ok' = 'true' and zk->>'key' is null and zk->>'serial_no' = 'CQZ72345' from k), (select zk::text from k));
select pg_temp.ok('owner adds a Hikvision machine and gets its key once', (select hik->>'ok' = 'true' and length(hik->>'key') = 36 from k));
select pg_temp.ok('only the key''s fingerprint is stored', (select key_hash <> (select hik->>'key' from k) and length(key_hash) = 64 from public.bio_devices where serial_no = 'DS-K1T341'));
select pg_temp.ok('MUST REFUSE: the same machine added twice (one machine, one shop)', pg_temp.call(1, format('select public.bio_device_add(%L::uuid, ''zk'', ''CQZ72345'', ''Again'')', pg_temp.c1()))->>'error' like '%serial_taken%');
select pg_temp.ok('MUST REFUSE: a cashier cannot add a machine', pg_temp.call(5, format('select public.bio_device_add(%L::uuid, ''zk'', ''AAA111'', ''x'')', pg_temp.c1()))->>'error' like '%only the owner or a manager%');
select pg_temp.ok('MUST REFUSE: someone from another shop cannot list machines', pg_temp.call(3, format('select public.bio_device_list(%L::uuid)', pg_temp.c1()))->>'error' like '%not_allowed%');
select pg_temp.ok('the list shows 2 machines and no key', jsonb_array_length(pg_temp.call(1, format('select public.bio_device_list(%L::uuid)', pg_temp.c1()))) = 2
  and pg_temp.call(1, format('select public.bio_device_list(%L::uuid)', pg_temp.c1()))::text not like '%key%');
-- punches from the Edge Function
create temp table i1 as select pg_temp.svc($q$select public.bio_ingest('zk', 'cqz72345', null, '[{"person":"12","at":"2026-12-29T09:02:11+05:30","method":"finger"},{"person":"12","at":"2026-12-29T18:31:00+05:30","method":"finger"},{"person":"bad person","at":"2026-12-29T09:00:00+05:30"},{"person":"13","at":"not a time"}]'::jsonb)$q$) j;
grant select on i1 to public;
select pg_temp.ok('ZKTeco punches saved (2), bad rows skipped (2)', (select j->>'saved' = '2' and j->>'skipped' = '2' from i1), (select j::text from i1));
select pg_temp.ok('the same punches sent again are stored once', pg_temp.svc($q$select public.bio_ingest('zk', 'CQZ72345', null, '[{"person":"12","at":"2026-12-29T09:02:11+05:30"}]'::jsonb)$q$)->>'saved' = '0');
select pg_temp.ok('MUST REFUSE: an unknown machine', pg_temp.svc($q$select public.bio_ingest('zk', 'NOPE999', null, '[{"person":"1","at":"2026-12-29T09:00:00+05:30"}]'::jsonb)$q$)->>'reason' = 'unknown');
select pg_temp.ok('MUST REFUSE: Hikvision with a wrong key', pg_temp.svc($q$select public.bio_ingest('hik', 'DS-K1T341', 'wrong', '[{"person":"7","at":"2026-12-29T09:00:00+05:30"}]'::jsonb)$q$)->>'reason' = 'key');
select pg_temp.ok('Hikvision with the right key', pg_temp.svc(format($q$select public.bio_ingest('hik', 'DS-K1T341', %L, '[{"person":"7","at":"2026-12-29T09:05:00+05:30","method":"face"}]'::jsonb)$q$, (select hik->>'key' from k)))->>'saved' = '1');
select pg_temp.ok('MUST REFUSE: a punch far in the future', pg_temp.svc($q$select public.bio_ingest('zk', 'CQZ72345', null, '[{"person":"12","at":"2030-01-01T09:00:00+05:30"}]'::jsonb)$q$)->>'skipped' = '1');
select pg_temp.ok('MUST REFUSE: a signed-in person cannot send punches directly', pg_temp.call(1, $q$select public.bio_ingest('zk', 'CQZ72345', null, '[]'::jsonb)$q$)->>'error' like '%permission denied%');
select pg_temp.ok('MUST REFUSE: nobody reads the punches table directly', pg_temp.call(1, 'select to_jsonb(count(*)) from public.bio_punches')->>'error' like '%permission denied%');
-- the app reads new punches
create temp table r1 as select pg_temp.call(5, format('select public.bio_punches_since(%L::uuid, 0, 100)', pg_temp.c1())) j; grant select on r1 to public;
select pg_temp.ok('a cashier''s device reads the 3 punches, with the machine name', (select jsonb_array_length(j) = 3 and j->0->>'machine' = 'Front door' and j->0->>'person' = '12' from r1), (select j::text from r1));
select pg_temp.ok('after the last id: nothing new', jsonb_array_length(pg_temp.call(1, format('select public.bio_punches_since(%L::uuid, %s, 100)', pg_temp.c1(), (select max(id) from public.bio_punches)))) = 0);
select pg_temp.ok('MUST REFUSE: kitchen staff cannot read punches', pg_temp.call(6, format('select public.bio_punches_since(%L::uuid, 0, 100)', pg_temp.c1()))->>'error' like '%not_allowed%');
select pg_temp.ok('the machine shows how many punches and when last seen', (select punches = 2 and last_seen_at is not null from public.bio_devices where serial_no = 'CQZ72345'));
-- remove
select pg_temp.ok('MUST REFUSE: a cashier cannot remove a machine', pg_temp.call(5, format('select public.bio_device_remove(%L::uuid, %L::uuid)', pg_temp.c1(), (select zk->>'id' from k)))->>'error' like '%not_allowed%');
select pg_temp.ok('owner removes a machine', pg_temp.call(1, format('select public.bio_device_remove(%L::uuid, %L::uuid)', pg_temp.c1(), (select zk->>'id' from k)))->>'ok' = 'true');
select pg_temp.ok('a removed machine can no longer send', pg_temp.svc($q$select public.bio_ingest('zk', 'CQZ72345', null, '[{"person":"12","at":"2026-12-29T10:00:00+05:30"}]'::jsonb)$q$)->>'reason' = 'unknown');
select pg_temp.ok('its old punches stay for the salary records', (select count(*) from public.bio_punches where company_id = pg_temp.c1()::uuid) = 3);
select pg_temp.ok('the activity log records machines added and removed', (select count(*) from public.audit_log where company_id = pg_temp.c1()::uuid and action like 'Attendance machine%') = 3);
select n, case when ok then 'PASS' else 'FAIL' end as result, name, info from results order by n;
select count(*) filter (where ok) || ' passed, ' || count(*) filter (where not ok) || ' failed' as summary from results;

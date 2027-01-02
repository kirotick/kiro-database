-- Tests for 0040_guest_details.sql. Fresh database after 00_stubs.sql and every migration (twice).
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
\set P1 '''{"owner_name":"Cal","shop_name":"Call Cafe","mobile":"9876543210","outlet_type":"cafe"}'''
create temp table m1 as select pg_temp.as_val(pg_temp.u(1), 'select public.signup_create_shop(' || quote_literal(:P1) || ')') j;
grant select on m1 to public;
create or replace function pg_temp.c1() returns text language sql as $$ select j->>'company_id' from m1 $$;
insert into auth.users (id, email, email_confirmed_at) select pg_temp.u(i)::uuid, 'cal' || i || '@t.in', now() from generate_series(5, 9) i on conflict (id) do nothing;
insert into public.staff (company_id, user_id, name, role, email) values
  (pg_temp.c1()::uuid, pg_temp.u(5)::uuid, 'Mani Manager', 'manager', 'cal5@t.in'), (pg_temp.c1()::uuid, pg_temp.u(6)::uuid, 'Cash Kumar', 'cashier', 'cal6@t.in'),
  (pg_temp.c1()::uuid, pg_temp.u(7)::uuid, 'Kitchen K', 'kitchen', 'cal7@t.in'), (pg_temp.c1()::uuid, pg_temp.u(8)::uuid, 'Acc A', 'accountant', 'cal8@t.in'),
  (pg_temp.c1()::uuid, pg_temp.u(9)::uuid, 'Ravi Waiter', 'waiter', 'cal9@t.in');
update public.subscriptions set plan_code = 'pro', status = 'active', current_period_end = now() + interval '1 year' where company_id = pg_temp.c1()::uuid;

-- A second shop with the SAME table name T9 (spec test 9: restaurants with identical table numbers)
\set P3 '''{"owner_name":"Other","shop_name":"Other Cafe","mobile":"9876543211","outlet_type":"cafe"}'''
create temp table m3 as select pg_temp.as_val(pg_temp.u(3), 'select public.signup_create_shop(' || quote_literal(:P3) || ')') j;
grant select on m3 to public;
create or replace function pg_temp.c3() returns text language sql as $$ select j->>'company_id' from m3 $$;
update public.subscriptions set plan_code = 'pro', status = 'active', current_period_end = now() + interval '1 year' where company_id = pg_temp.c3()::uuid;
insert into public.qr_shops (company_id, enabled, mode) values (pg_temp.c1()::uuid, true, 'staff'), (pg_temp.c3()::uuid, true, 'staff') on conflict (company_id) do update set enabled = true;
insert into public.qr_tables (company_id, table_id, name, token) values (pg_temp.c1()::uuid, 't9', 'T9', 'SESSTEST2345SESSTEST'), (pg_temp.c3()::uuid, 't9', 'T9', 'XTHERSHP2345XTHERSHP') on conflict do nothing;
create or replace function pg_temp.k(x text) returns text language sql as $$ select encode(sha256(('phone-' || x)::bytea), 'hex') $$;
create or replace function pg_temp.q(u int, sqlt text) returns jsonb language sql as $$ select pg_temp.as_val(pg_temp.u(u), sqlt) $$;
-- Tests for 0040 (2 Jan 2027): guest details (name, mobile, birthday) and OTP on the table QR.
create or replace function pg_temp.T() returns text language sql as $$ select 'SESSTEST2345SESSTEST' $$;
create or replace function pg_temp.give(x text, nm text, ph text, bm int, bd int, consent boolean default true) returns jsonb language sql as $$
  select public.qr_guest_give(pg_temp.T(), pg_temp.k(x), nm, ph, bm, bd, consent, true) $$;
create or replace function pg_temp.place(x text, idem text) returns jsonb language sql as $$
  select public.qr_place(pg_temp.T(), '[{"itemId":"d1","qty":1}]'::jsonb, 20000, '', idem, pg_temp.k('order-' || idem), case when x is null then null else pg_temp.k(x) end) $$;
create or replace function pg_temp.lk(x text) returns public.qr_guest_links language sql as $$ select * from public.qr_guest_links where key_hash = pg_temp.k(x) $$;
create or replace function pg_temp.age(x text) returns void language sql as $$ update public.qr_guest_links set last_send_at = now() - interval '31 seconds' where key_hash = pg_temp.k(x) $$;

-- Off by default: nothing changes
select pg_temp.ok('guest details are off by default', (public.qr_lookup(pg_temp.T()))->>'ask_guest' = 'false' and (public.qr_guest_state(pg_temp.T(), pg_temp.k('A')))->>'ask' = 'false');
select pg_temp.ok('off: an order works as before', (pg_temp.place(null, 'gord0001'))->>'ok' = 'true');
select pg_temp.ok('MUST REFUSE: a cashier cannot switch guest details on', pg_temp.q(6, format('select public.qr_set_guest(%L::uuid, true, false)', pg_temp.c1()))::text like '%not_allowed%');
select pg_temp.ok('MUST REFUSE: a waiter cannot switch guest details on', pg_temp.q(9, format('select public.qr_set_guest(%L::uuid, true, false)', pg_temp.c1()))::text like '%not_allowed%');
select pg_temp.ok('MUST REFUSE: another shop''s owner cannot switch it on here', pg_temp.q(3, format('select public.qr_set_guest(%L::uuid, true, false)', pg_temp.c1()))::text like '%not_allowed%');
select pg_temp.ok('the manager switches guest details on (no OTP)', (pg_temp.q(5, format('select public.qr_set_guest(%L::uuid, true, false)', pg_temp.c1())))->>'askGuest' = 'true');
select pg_temp.ok('switching on is in the audit log', exists (select 1 from public.audit_log where company_id = pg_temp.c1()::uuid and action = 'QR guest details on'));
select pg_temp.ok('the table page now asks (lookup and state)', (public.qr_lookup(pg_temp.T()))->>'ask_guest' = 'true' and (public.qr_lookup(pg_temp.T()))->>'guest_otp' = 'false'
  and (public.qr_guest_state(pg_temp.T(), pg_temp.k('A')))->>'status' = 'none');
select pg_temp.ok('the other shop is not affected', (public.qr_lookup('XTHERSHP2345XTHERSHP'))->>'ask_guest' = 'false');

-- Required details
select pg_temp.ok('MUST REFUSE an order before details are given', (pg_temp.place('A', 'gord0002'))->>'error' = 'guest_details');
select pg_temp.ok('MUST REFUSE an order with no phone secret at all', (pg_temp.place(null, 'gord0003'))->>'error' = 'guest_details');
select pg_temp.ok('MUST REFUSE: name missing', (pg_temp.give('A', ' ', '9876501234', null, null))->>'error' = 'bad_name');
select pg_temp.ok('MUST REFUSE: mobile too short', (pg_temp.give('A', 'Ravi', '98765', null, null))->>'error' = 'bad_phone');
select pg_temp.ok('MUST REFUSE: mobile not an Indian mobile (starts with 5)', (pg_temp.give('A', 'Ravi', '5876501234', null, null))->>'error' = 'bad_phone');
select pg_temp.ok('MUST REFUSE: 12 digits not starting 91', (pg_temp.give('A', 'Ravi', '449876501234', null, null))->>'error' = 'bad_phone');
select pg_temp.ok('MUST REFUSE: 30 February', (pg_temp.give('A', 'Ravi', '9876501234', 2, 30))->>'error' = 'bad_birthday');
select pg_temp.ok('MUST REFUSE: only a month, no day', (pg_temp.give('A', 'Ravi', '9876501234', 5, null))->>'error' = 'bad_birthday');
select pg_temp.ok('MUST REFUSE: consent box not ticked', (pg_temp.give('A', 'Ravi', '9876501234', null, null, false))->>'error' = 'no_consent');
select pg_temp.ok('nothing was saved for the refused tries', not exists (select 1 from public.qr_guests where company_id = pg_temp.c1()::uuid));
create temp table g1 as select pg_temp.give('A', '  Ravi   <b>Kumar</b> ', '+91 98765 01234', 2, 29) j; grant select on g1 to public;
select pg_temp.ok('name + mobile + birthday (29 Feb) are accepted; no OTP needed', (select j->>'status' = 'given' and j->>'done' = 'true' from g1), (select j::text from g1));
select pg_temp.ok('the code is not returned when OTP is off', (select j ? 'code' = false from g1));
select pg_temp.ok('the guest is in the shop list: 10-digit mobile, day and month only, consent time kept',
  exists (select 1 from public.qr_guests where company_id = pg_temp.c1()::uuid and phone = '9876501234' and bday_month = 2 and bday_day = 29 and consent_at is not null and verified_at is null));
select pg_temp.ok('the name is cleaned (no < > marks, single spaces)', (select name from public.qr_guests where phone = '9876501234') = 'Ravi bKumar/b', (select name from public.qr_guests where phone = '9876501234'));
select pg_temp.ok('birthday is optional', (pg_temp.give('B', 'Sita', '9123456780', null, null))->>'done' = 'true');
create temp table o1 as select pg_temp.place('A', 'gord0004') j; grant select on o1 to public;
select pg_temp.ok('after details the phone can order', (select j->>'ok' = 'true' from o1), (select j::text from o1));
select pg_temp.ok('the order carries the guest', (select g.guest_id = q.id from public.guest_orders g, public.qr_guests q where g.idem = 'gord0004' and q.phone = '9876501234'));
select pg_temp.ok('details are per phone: another phone must give its own', (pg_temp.place('C', 'gord0005'))->>'error' = 'guest_details');
update public.qr_guests set last_seen = now() - interval '7 hours' where phone = '9876501234';
select pg_temp.give('A2', 'Ravi K', '9876501234', null, null);
select pg_temp.ok('a later visit counts (visits 2) and keeps the birthday', (select visits = 2 and bday_month = 2 and name = 'Ravi K' from public.qr_guests where phone = '9876501234'));
select pg_temp.give('A3', 'Old', '9000000001', null, null);
update public.qr_guest_links set updated_at = now() - interval '13 hours' where key_hash = pg_temp.k('A3');
select pg_temp.ok('details older than 12 hours are asked again', (public.qr_guest_state(pg_temp.T(), pg_temp.k('A3')))->>'status' = 'none'
  and (pg_temp.place('A3', 'gord0006'))->>'error' = 'guest_details');

-- OTP on
select pg_temp.ok('the owner switches OTP on', (pg_temp.q(1, format('select public.qr_set_guest(%L::uuid, true, true)', pg_temp.c1())))->>'guestOtp' = 'true');
select pg_temp.ok('OTP on is in the audit log', exists (select 1 from public.audit_log where company_id = pg_temp.c1()::uuid and action = 'QR guest OTP on'));
select pg_temp.ok('OTP cannot be on without details (details off turns OTP off)', (pg_temp.q(1, format('select public.qr_set_guest(%L::uuid, false, true)', pg_temp.c1())))->>'guestOtp' = 'false'
  and (pg_temp.q(1, format('select public.qr_set_guest(%L::uuid, true, true)', pg_temp.c1())))->>'guestOtp' = 'true');
select pg_temp.ok('MUST REFUSE: a phone with details but no OTP cannot order now', (pg_temp.place('A', 'gord0007'))->>'error' = 'guest_details');
create temp table c1 as select pg_temp.give('D', 'Deepa', '9988776655', 12, 25) j; grant select on c1 to public;
select pg_temp.ok('with OTP on a 6-digit code is made for the server to send', (select j->>'status' = 'code_sent' and j->>'code' ~ '^[0-9]{6}$' and j->>'phone' = '9988776655' from c1), (select j::text from c1));
select pg_temp.ok('the code is stored only as a hash; test mode keeps it for staff', (select code_hash ~ '^[0-9a-f]{64}$' and code_hash <> (select j->>'code' from c1) and test_code = (select j->>'code' from c1) from pg_temp.lk('D')));
select pg_temp.ok('state says code sent, not done', (public.qr_guest_state(pg_temp.T(), pg_temp.k('D')))->>'status' = 'code_sent' and (public.qr_guest_state(pg_temp.T(), pg_temp.k('D')))->>'done' = 'false');
select pg_temp.ok('MUST REFUSE: order before the code is typed', (pg_temp.place('D', 'gord0008'))->>'error' = 'guest_details');
select pg_temp.ok('MUST REFUSE: a second code within 30 seconds', (pg_temp.give('D', 'Deepa', '9988776655', 12, 25))->>'error' = 'code_wait');
create temp table v1 as select public.qr_guest_verify(pg_temp.T(), pg_temp.k('D'), case when (select j->>'code' from c1) = '000000' then '111111' else '000000' end) j; grant select on v1 to public;
select pg_temp.ok('a wrong code is refused and says how many tries are left', (select j->>'error' = 'wrong_code' and j->>'left' = '4' from v1), (select j::text from v1));
select pg_temp.ok('MUST REFUSE: a code from another phone''s secret does not work', (public.qr_guest_verify(pg_temp.T(), pg_temp.k('Z'), (select j->>'code' from c1)))->>'error' = 'no_code');
-- 5 wrong tries lock that code
do $$ begin for i in 1..4 loop perform public.qr_guest_verify(pg_temp.T(), pg_temp.k('D'), 'abc'); end loop; end $$;
select pg_temp.ok('after 5 wrong tries even the right code is refused', (public.qr_guest_verify(pg_temp.T(), pg_temp.k('D'), (select j->>'code' from c1)))->>'error' = 'too_many_tries');
select pg_temp.age('D');
create temp table c2 as select pg_temp.give('D', 'Deepa', '9988776655', 12, 25) j; grant select on c2 to public;
select pg_temp.ok('Send again after 30 s makes a new code', (select j->>'status' = 'code_sent' from c2));
select pg_temp.ok('the old code no longer works', (select j->>'code' from c1) = (select j->>'code' from c2)
  or (public.qr_guest_verify(pg_temp.T(), pg_temp.k('D'), (select j->>'code' from c1)))->>'error' = 'wrong_code');
create temp table v2 as select public.qr_guest_verify(pg_temp.T(), pg_temp.k('D'), (select j->>'code' from c2)) j; grant select on v2 to public;
select pg_temp.ok('the right new code checks the number', (select j->>'status' = 'verified' from v2), (select j::text from v2));
select pg_temp.ok('the guest is saved as checked; the test code is wiped', exists (select 1 from public.qr_guests where phone = '9988776655' and verified_at is not null)
  and (select test_code is null and code_hash is null from pg_temp.lk('D')));
select pg_temp.ok('the checked phone can order', (pg_temp.place('D', 'gord0009'))->>'ok' = 'true');
select pg_temp.ok('the same number on the same phone again needs no new code', (pg_temp.give('D', 'Deepa S', '9988776655', null, null))->>'status' = 'verified');
-- Expiry
select pg_temp.give('E', 'Esha', '9876543000', null, null);
update public.qr_guest_links set code_expires = now() - interval '1 second' where key_hash = pg_temp.k('E');
select pg_temp.ok('an old code (over 10 minutes) is refused', (public.qr_guest_verify(pg_temp.T(), pg_temp.k('E'), (select test_code from pg_temp.lk('E'))))->>'error' = 'code_expired');
select pg_temp.ok('state shows expired so the page offers Send again', (public.qr_guest_state(pg_temp.T(), pg_temp.k('E')))->>'status' = 'expired');
-- Send limits
select pg_temp.give('F', 'Farah', '9876543111', null, null); select pg_temp.age('F');
select pg_temp.give('F', 'Farah', '9876543111', null, null); select pg_temp.age('F');
select pg_temp.give('F', 'Farah', '9876543111', null, null); select pg_temp.age('F');
select pg_temp.ok('MUST REFUSE: a 4th code within 15 minutes from one phone', (pg_temp.give('F', 'Farah', '9876543111', null, null))->>'error' = 'too_many_codes');
select pg_temp.give('G1', 'Gita', '9876543222', null, null); select pg_temp.give('G2', 'Gita', '9876543222', null, null);
select pg_temp.give('G3', 'Gita', '9876543222', null, null); select pg_temp.give('G4', 'Gita', '9876543222', null, null);
select pg_temp.ok('MUST REFUSE: a 5th code to one mobile number within an hour (from any phone)', (pg_temp.give('G5', 'Gita', '9876543222', null, null))->>'error' = 'too_many_codes');
-- Test mode: codes for the staff
select pg_temp.ok('a waiter sees the test codes to read out (table, first name, last 4 digits); expired ones are not listed', (pg_temp.q(9, format('select public.qr_guest_codes(%L::uuid)', pg_temp.c1())))->'codes' @> '[{"tableName":"T9","name":"Esha"}]'::jsonb is false
  and (pg_temp.q(9, format('select public.qr_guest_codes(%L::uuid)', pg_temp.c1())))->'codes' @> '[{"tableName":"T9","name":"Farah","phoneEnd":"3111"}]'::jsonb);
select pg_temp.ok('MUST REFUSE: the kitchen cannot see guest codes', pg_temp.q(7, format('select public.qr_guest_codes(%L::uuid)', pg_temp.c1()))::text like '%not_allowed%');
select pg_temp.ok('MUST REFUSE: another shop cannot see this shop''s codes', pg_temp.q(3, format('select public.qr_guest_codes(%L::uuid)', pg_temp.c1()))::text like '%not_allowed%');
create temp table cr as select public.qr_guest_give(pg_temp.T(), pg_temp.k('R'), 'Real', '9876543333', null, null, true, false) j; grant select on cr to public;
select pg_temp.ok('with real SMS (not test mode) the code is never kept for staff', (select test_code is null from pg_temp.lk('R')) and (select j->>'test' = 'false' from cr));

-- OTP is enough with the phone check on (owner 2 Jan 2027)
select pg_temp.q(5, format('select public.qr_set_check_phones(%L::uuid, true)', pg_temp.c1()));
select pg_temp.ok('MUST REFUSE: a phone without a checked number cannot even ask to order', (public.qr_join(pg_temp.T(), pg_temp.k('N'), 'x'))->>'error' = 'guest_details');
create temp table jd as select public.qr_join(pg_temp.T(), pg_temp.k('D'), 'iPhone') j; grant select on jd to public;
select pg_temp.ok('the first checked phone at a closed table still waits for staff to open it', (select j->>'session' = 'requested' and j->>'device' = 'waiting' from jd), (select j::text from jd));
select pg_temp.ok('the staff card shows the first name and last 4 digits', exists (select 1 from public.session_devices where key_hash = pg_temp.k('D') and label = 'Deepa · 6655'));
select pg_temp.q(9, format('select public.qr_device_decide(%L::uuid, true)', (select id from public.session_devices where key_hash = pg_temp.k('D'))));
select pg_temp.ok('the waiter allows it: the table is open', (select s.status = 'open' from public.table_sessions s join public.session_devices d on d.session_id = s.id where d.key_hash = pg_temp.k('D')));
select pg_temp.give('H', 'Hari', '9876543444', null, null);
select public.qr_guest_verify(pg_temp.T(), pg_temp.k('H'), (select test_code from pg_temp.lk('H')));
create temp table jh as select public.qr_join(pg_temp.T(), pg_temp.k('H'), 'Android') j; grant select on jh to public;
select pg_temp.ok('a friend with a checked number joins the open table at once (no waiter tap)', (select j->>'device' = 'allowed' from jh), (select j::text from jh));
select pg_temp.ok('...and can order', (pg_temp.place('H', 'gord0010'))->>'ok' = 'true');
select pg_temp.give('I', 'Isha', '9876543555', null, null);
select public.qr_join(pg_temp.T(), pg_temp.k('I'), 'x');
select pg_temp.ok('MUST REFUSE: joining before the code is typed', (public.qr_join(pg_temp.T(), pg_temp.k('I'), 'x'))->>'error' = 'guest_details');
select public.qr_guest_verify(pg_temp.T(), pg_temp.k('I'), (select test_code from pg_temp.lk('I')));
select pg_temp.ok('after the code the friend joins as allowed', (public.qr_join(pg_temp.T(), pg_temp.k('I'), 'x'))->>'device' = 'allowed');
select pg_temp.q(5, format('select public.qr_set_check_phones(%L::uuid, false)', pg_temp.c1()));

-- The guest list
create temp table gl as select pg_temp.q(1, format('select public.qr_guests_list(%L::uuid)', pg_temp.c1())) j; grant select on gl to public;
select pg_temp.ok('the owner sees the guest list with mobile, birthday, visits, checked', (select j @> '[{"phone":"9988776655","bdayMonth":12,"bdayDay":25,"checked":true}]'::jsonb from gl)
  and (select j @> '[{"phone":"9876501234","visits":2}]'::jsonb from gl), (select left(j::text, 300) from gl));
select pg_temp.ok('the manager sees it too', jsonb_typeof(pg_temp.q(5, format('select public.qr_guests_list(%L::uuid)', pg_temp.c1()))) = 'array');
select pg_temp.ok('MUST REFUSE: a waiter cannot read the guest list', pg_temp.q(9, format('select public.qr_guests_list(%L::uuid)', pg_temp.c1()))::text like '%not_allowed%');
select pg_temp.ok('MUST REFUSE: a cashier cannot read the guest list', pg_temp.q(6, format('select public.qr_guests_list(%L::uuid)', pg_temp.c1()))::text like '%not_allowed%');
select pg_temp.ok('MUST REFUSE: another shop''s owner cannot read this list', pg_temp.q(3, format('select public.qr_guests_list(%L::uuid)', pg_temp.c1()))::text like '%not_allowed%');
select pg_temp.ok('the other shop''s own list is empty', (pg_temp.q(3, format('select public.qr_guests_list(%L::uuid)', pg_temp.c3()))) = '[]'::jsonb);
select pg_temp.ok('MUST REFUSE: a cashier cannot remove a guest', pg_temp.q(6, format('select public.qr_guest_remove(%L::uuid, %L::uuid)', pg_temp.c1(), (select id from public.qr_guests where phone = '9876501234')))::text like '%not_allowed%');
select pg_temp.ok('MUST REFUSE: removing another shop''s guest id', pg_temp.q(3, format('select public.qr_guest_remove(%L::uuid, %L::uuid)', pg_temp.c3(), (select id from public.qr_guests where phone = '9876501234')))::text like '%guest not found%');
select pg_temp.ok('the manager removes a guest who asked to be forgotten', (pg_temp.q(5, format('select public.qr_guest_remove(%L::uuid, %L::uuid)', pg_temp.c1(), (select id from public.qr_guests where phone = '9876501234'))))->>'ok' = 'true');
select pg_temp.ok('the guest and their links are gone; the order stays without the guest', not exists (select 1 from public.qr_guests where phone = '9876501234')
  and not exists (select 1 from public.qr_guest_links where phone = '9876501234') and (select guest_id is null from public.guest_orders where idem = 'gord0004'));
select pg_temp.ok('the removal is in the audit log', exists (select 1 from public.audit_log where company_id = pg_temp.c1()::uuid and action = 'QR guest removed'));

-- Locked down
select pg_temp.ok('MUST REFUSE: anon cannot give details directly', pg_temp.as_anon('select public.qr_guest_give(''SESSTEST2345SESSTEST'', ''' || pg_temp.k('A') || ''', ''a'', ''9876543210'', null, null, true, true)') like '%permission denied%');
select pg_temp.ok('MUST REFUSE: a signed-in user cannot give details or check codes directly', pg_temp.q(1, 'select public.qr_guest_give(''SESSTEST2345SESSTEST'', ''' || pg_temp.k('A') || ''', ''a'', ''9876543210'', null, null, true, true)')::text like '%permission denied%'
  and pg_temp.q(1, 'select public.qr_guest_verify(''SESSTEST2345SESSTEST'', ''' || pg_temp.k('A') || ''', ''123456'')')::text like '%permission denied%');
select pg_temp.ok('MUST REFUSE: nobody reads guests or codes directly', pg_temp.q(1, 'select to_jsonb(count(*)) from public.qr_guests')::text like '%permission denied%'
  and pg_temp.q(1, 'select to_jsonb(count(*)) from public.qr_guest_links')::text like '%permission denied%');
select pg_temp.ok('both tables have RLS on and no policies', (select bool_and(relrowsecurity) from pg_class where relname in ('qr_guests', 'qr_guest_links') and relnamespace = 'public'::regnamespace)
  and not exists (select 1 from pg_policies where tablename in ('qr_guests', 'qr_guest_links')));
select n, case when ok then 'PASS' else 'FAIL' end as result, name, info from results order by n;
select count(*) filter (where ok) || ' passed, ' || count(*) filter (where not ok) || ' failed' as summary from results;

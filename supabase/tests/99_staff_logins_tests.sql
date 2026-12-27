-- Tests for 0025_staff_logins.sql. Fresh database after 00_stubs.sql and every migration (twice).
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
insert into auth.users (id, email, email_confirmed_at) select ('00000000-0000-0000-0000-0000000099' || lpad(i::text, 2, '0'))::uuid, 'q' || i || '@t.in', now() from generate_series(1, 12) i;
create or replace function pg_temp.u(i int) returns text language sql as $$ select '00000000-0000-0000-0000-0000000099' || lpad(i::text, 2, '0') $$;
insert into public.companies (id, name, country_code, shop_no) values ('eeeeeeee-0000-0000-0000-00000000000a','Staff A','IN','KR-IN-00012'), ('eeeeeeee-0000-0000-0000-00000000000b','Staff B','IN','KR-IN-00034'), ('eeeeeeee-0000-0000-0000-00000000000e','Ended','IN','KR-IN-00056');
-- The shop-number trigger gives each shop its own number (it never changes): usernames end with shop A's number.
create or replace function pg_temp.un(base text) returns text language sql as $$
  select base || ltrim(regexp_replace((select shop_no from public.companies where id = 'eeeeeeee-0000-0000-0000-00000000000a'), '[^0-9]', '', 'g'), '0') $$;
insert into public.plans (code, name, price_paise_monthly, max_counters) values ('pro','Pro',0,10) on conflict (code) do nothing;
insert into public.subscriptions (company_id, plan_code, status, current_period_end, outlets) values
 ('eeeeeeee-0000-0000-0000-00000000000a','pro','active', now() + interval '1 year', 1),
 ('eeeeeeee-0000-0000-0000-00000000000b','pro','active', now() + interval '1 year', 1),
 ('eeeeeeee-0000-0000-0000-00000000000e','pro','active', now() - interval '1 day', 1);
insert into public.staff (company_id, email, name, role, user_id) values
 ('eeeeeeee-0000-0000-0000-00000000000a','q1@t.in','Owner A','owner', pg_temp.u(1)::uuid),
 ('eeeeeeee-0000-0000-0000-00000000000a','q2@t.in','Manager A','manager', pg_temp.u(2)::uuid),
 ('eeeeeeee-0000-0000-0000-00000000000a','q3@t.in','Cashier A','cashier', pg_temp.u(3)::uuid),
 ('eeeeeeee-0000-0000-0000-00000000000b','q7@t.in','Owner B','owner', pg_temp.u(7)::uuid),
 ('eeeeeeee-0000-0000-0000-00000000000e','q8@t.in','Owner E','owner', pg_temp.u(8)::uuid);
\set A '''eeeeeeee-0000-0000-0000-00000000000a'''
create or replace function pg_temp.mk(u int, app text, nm text, rl text, co text default 'eeeeeeee-0000-0000-0000-00000000000a') returns jsonb language sql as $$
  select pg_temp.as_val(pg_temp.u(u), format('select public.staff_make_login(%L::uuid, %L, %L, %L)', co, app, nm, rl)) $$;
create or replace function pg_temp.chk(un text, pc text) returns jsonb language sql as $$ select public.staff_login_check(un, pc) $$;
create temp table made (k text primary key, v jsonb); grant all on made to public;

-- ---------- making a login ----------
insert into made select 'ravi', pg_temp.mk(1, 'st-ravi', 'Ravi Kumar', 'cashier');
select pg_temp.ok('owner makes a login: username from first name + shop number', (select v ->> 'username' from made where k = 'ravi') = pg_temp.un('ravi'), (select v::text from made where k = 'ravi'));
select pg_temp.ok('passcode is 6 numbers', (select v ->> 'passcode' from made where k = 'ravi') ~ '^[0-9]{6}$');
select pg_temp.ok('only a hash is kept, never the passcode', (select pin_hash from public.staff where username = pg_temp.un('ravi')) like '$2%' and (select pin_hash from public.staff where username = pg_temp.un('ravi')) <> (select v ->> 'passcode' from made where k = 'ravi'));
insert into made select 'ravi2', pg_temp.mk(1, 'st-ravi-2', 'Ravi Shankar', 'waiter');
select pg_temp.ok('a second Ravi gets ravi12b', (select v ->> 'username' from made where k = 'ravi2') = pg_temp.un('ravi') || 'b', (select v::text from made where k = 'ravi2'));
insert into made select 'demo', pg_temp.mk(1, 'st-demo', 'Demo', 'kitchen');
select pg_temp.ok('a name can never make a demo-like username', (select v ->> 'username' from made where k = 'demo') = pg_temp.un('sdemo'), (select v::text from made where k = 'demo'));
insert into made select 'odd', pg_temp.mk(1, 'st-odd', 'Ü', 'kitchen');
select pg_temp.ok('a name with no plain letters still gets a username', (select v ->> 'username' from made where k = 'odd') ~ '^[a-z][a-z0-9]{2,23}$', (select v::text from made where k = 'odd'));
insert into made select 'ravi-again', pg_temp.mk(1, 'st-ravi', 'Ravi Kumar', 'cashier');
select pg_temp.ok('making it again keeps the username and gives a new passcode (reset)', (select v ->> 'username' from made where k = 'ravi-again') = pg_temp.un('ravi')
  and (select v ->> 'passcode' from made where k = 'ravi-again') <> (select v ->> 'passcode' from made where k = 'ravi'));
select pg_temp.ok('manager makes a cashier login', pg_temp.mk(2, 'st-asha', 'Asha', 'cashier') ? 'username');
select pg_temp.ok('MUST REFUSE: manager makes a manager login', pg_temp.mk(2, 'st-m2', 'Mona', 'manager') ->> 'error' like '%not_allowed%');
select pg_temp.ok('MUST REFUSE: cashier makes a login', pg_temp.mk(3, 'st-x', 'Xen', 'cashier') ->> 'error' like '%not_allowed%');
select pg_temp.ok('MUST REFUSE: making an owner login this way', pg_temp.mk(1, 'st-o2', 'Other', 'owner') ->> 'error' like '%not_allowed%');
select pg_temp.ok('MUST REFUSE: another shop''s owner', pg_temp.mk(7, 'st-y', 'Yash', 'cashier') ->> 'error' like '%not_allowed%');
select pg_temp.ok('MUST REFUSE: shop whose plan ended', pg_temp.mk(8, 'st-z', 'Zara', 'cashier', 'eeeeeeee-0000-0000-0000-00000000000e') ->> 'error' like '%plan_ended%');
select pg_temp.ok('MUST REFUSE: empty name', pg_temp.mk(1, 'st-e', '  ', 'cashier') ->> 'error' like '%invalid_input%');
select pg_temp.ok('MUST REFUSE: odd staff id', pg_temp.mk(1, 'st e;--', 'Eve', 'cashier') ->> 'error' like '%invalid_input%');
select pg_temp.ok('MUST REFUSE: anon cannot make logins', not has_function_privilege('anon', 'public.staff_make_login(uuid,text,text,text)', 'execute'));
select pg_temp.ok('MUST REFUSE: signed-in people cannot call the sign-in check directly', not has_function_privilege('authenticated', 'public.staff_login_check(text,text)', 'execute') and not has_function_privilege('anon', 'public.staff_login_check(text,text)', 'execute'));
select pg_temp.ok('MUST REFUSE: nobody but the server links accounts', not has_function_privilege('authenticated', 'public.staff_link_user(uuid,uuid)', 'execute'));
select pg_temp.ok('MUST REFUSE: nobody reads the hash', not has_column_privilege('authenticated', 'public.staff', 'pin_hash', 'select'));
select pg_temp.ok('a made login is in the activity log', exists (select 1 from public.audit_log where company_id = :A and action = 'Staff added' and detail like 'Ravi Kumar%'));
-- passcode quality over many tries
select pg_temp.ok('passcodes are never all one digit or a straight run (500 tries)', not exists (select 1 from (select public.staff_new_passcode() p from generate_series(1, 500)) x
  where p ~ '^(.)\1+$' or p in ('123456','654321','012345') or p ~ '^(..)\1\1$' or p !~ '^[0-9]{6}$'));
select pg_temp.ok('passcodes vary (500 tries, at least 490 different)', (select count(distinct p) from (select public.staff_new_passcode() p from generate_series(1, 500)) x) >= 490);

-- ---------- signing in ----------
select pg_temp.ok('right passcode: ok with shop, role and name', (select r ->> 'ok' = 'true' and r ->> 'company_id' = 'eeeeeeee-0000-0000-0000-00000000000a' and r ->> 'role' = 'cashier' and r ->> 'shop_no' = (select shop_no from public.companies where id = :A) and r ->> 'app_id' = 'st-ravi'
  from (select pg_temp.chk(pg_temp.un('ravi'), (select v ->> 'passcode' from made where k = 'ravi-again')) r) x));
select pg_temp.ok('MUST REFUSE: the old passcode after a reset', pg_temp.chk(pg_temp.un('ravi'), (select v ->> 'passcode' from made where k = 'ravi')) ->> 'ok' = 'false');
select pg_temp.ok('username is not case sensitive', pg_temp.chk(' ' || upper(pg_temp.un('ravi')) || ' ', (select v ->> 'passcode' from made where k = 'ravi-again')) ->> 'ok' = 'true');
select pg_temp.ok('MUST REFUSE: unknown username, same answer as a wrong passcode', pg_temp.chk('nobody99', '123456') = '{"ok": false, "reason": "wrong"}'::jsonb);
select pg_temp.ok('MUST REFUSE: a passcode that is not 6 numbers', pg_temp.chk(pg_temp.un('ravi'), 'abc') ->> 'ok' = 'false');
select pg_temp.ok('MUST REFUSE: empty username', pg_temp.chk('', '') ->> 'ok' = 'false');
-- 5 wrong: locked
select pg_temp.chk(pg_temp.un('ravi') || 'b', '000001'); select pg_temp.chk(pg_temp.un('ravi') || 'b', '000002'); select pg_temp.chk(pg_temp.un('ravi') || 'b', '000003');
select pg_temp.ok('wrong passcode says how many tries are left', pg_temp.chk(pg_temp.un('ravi') || 'b', '000004') ->> 'tries_left' = '1');
select pg_temp.ok('5th wrong passcode locks the login', pg_temp.chk(pg_temp.un('ravi') || 'b', '000005') ->> 'reason' = 'locked');
select pg_temp.ok('MUST REFUSE: even the right passcode while locked', pg_temp.chk(pg_temp.un('ravi') || 'b', (select v ->> 'passcode' from made where k = 'ravi2')) ->> 'reason' = 'locked');
select pg_temp.ok('the owner sees it is locked', exists (select 1 from jsonb_array_elements(pg_temp.as_val(pg_temp.u(1), 'select public.staff_logins(''eeeeeeee-0000-0000-0000-00000000000a'')')) e where e ->> 'username' = pg_temp.un('ravi') || 'b' and e ->> 'locked_until' is not null));
select pg_temp.ok('MUST REFUSE: a cashier unlocking', pg_temp.as_val(pg_temp.u(3), 'select public.staff_login_action(''eeeeeeee-0000-0000-0000-00000000000a'', ''st-ravi-2'', ''unlock'')') ->> 'error' like '%not_allowed%');
select pg_temp.ok('the owner unlocks it', pg_temp.as_val(pg_temp.u(1), 'select public.staff_login_action(''eeeeeeee-0000-0000-0000-00000000000a'', ''st-ravi-2'', ''unlock'')') ->> 'ok' = 'true');
select pg_temp.ok('after unlocking, the right passcode works', pg_temp.chk(pg_temp.un('ravi') || 'b', (select v ->> 'passcode' from made where k = 'ravi2')) ->> 'ok' = 'true');
select pg_temp.ok('unlocking is in the activity log', exists (select 1 from public.audit_log where action = 'Staff login unlocked'));
select pg_temp.ok('the owner ends a login', pg_temp.as_val(pg_temp.u(1), 'select public.staff_login_action(''eeeeeeee-0000-0000-0000-00000000000a'', ''st-ravi-2'', ''end'')') ->> 'ok' = 'true');
select pg_temp.ok('MUST REFUSE: an ended login', pg_temp.chk(pg_temp.un('ravi') || 'b', (select v ->> 'passcode' from made where k = 'ravi2')) ->> 'ok' = 'false');
select pg_temp.ok('MUST REFUSE: other shops cannot list these logins', jsonb_array_length(pg_temp.as_val(pg_temp.u(7), 'select public.staff_logins(''eeeeeeee-0000-0000-0000-00000000000a'')')) = 0);
select pg_temp.ok('MUST REFUSE: a cashier cannot list logins', jsonb_array_length(pg_temp.as_val(pg_temp.u(3), 'select public.staff_logins(''eeeeeeee-0000-0000-0000-00000000000a'')')) = 0);
-- linking the account
select public.staff_link_user((select id from public.staff where username = pg_temp.un('ravi')), pg_temp.u(11)::uuid);
select pg_temp.ok('the sign-in account is linked once', (select user_id::text from public.staff where username = pg_temp.un('ravi')) = pg_temp.u(11));
select public.staff_link_user((select id from public.staff where username = pg_temp.un('ravi')), pg_temp.u(12)::uuid);
select pg_temp.ok('MUST REFUSE: relinking to another account', (select user_id::text from public.staff where username = pg_temp.un('ravi')) = pg_temp.u(11));
select pg_temp.ok('the linked staff sees their shop (my_shop)', pg_temp.as_val(pg_temp.u(11), 'select public.my_shop()') -> 'company' ->> 'id' = 'eeeeeeee-0000-0000-0000-00000000000a');
select pg_temp.ok('the linked staff can sync bills (cashier rules)', jsonb_array_length(pg_temp.as_val(pg_temp.u(11), 'select public.pos_push(''eeeeeeee-0000-0000-0000-00000000000a'', ''[{"kind":"order","id":"x1","data":{"total":1},"base_version":0}]''::jsonb)') -> 'applied') = 1);
select pg_temp.ok('MUST REFUSE: user-id lookup only for staff addresses', public.staff_login_user_id('q1@t.in') is null);

select n, case when ok then 'PASS' else 'FAIL' end as result, name, info from results order by n;
select count(*) filter (where ok) || ' passed, ' || count(*) filter (where not ok) || ' failed' as summary from results;

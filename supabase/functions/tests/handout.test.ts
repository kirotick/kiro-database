// Tests the "team" function's hand-out logins (0023): KIRO team username + one password, own password at first
// sign-in, password reset, and demos. Against the REAL local Postgres (people from 10_backend_tests.sql: founder ...d1,
// shop owner ...a1). The caller's token is "<user id>:<aal>", turned into the JWT claims Supabase would give.
// Run: node --experimental-strip-types functions/tests/handout.test.ts   (PGHOST/PGPORT/PGUSER set)
import { execFileSync } from 'node:child_process';
import { handle, handoutPassword, ownPasswordProblem, type Deps } from '../team/core.ts';

const FOUNDER = '00000000-0000-0000-0000-0000000000d1', OWNER = '00000000-0000-0000-0000-0000000000a1';
function sql(q: string): string { return execFileSync('psql', ['-X', '-q', '-t', '-A', '-v', 'ON_ERROR_STOP=1', '-c', q], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim(); }
function trySql(q: string): string | null { try { sql(q); return null; } catch (e: any) { const m = String(e.stderr || e.message).match(/ERROR:\s+(.*)/); return m ? m[1] : 'error'; } }
function lit(v: unknown): string {
  if (v === null || v === undefined) return 'null';
  const tag = '$q' + Math.random().toString(36).slice(2, 8) + '$'; return tag + String(v) + tag;
}
let pass = 0, fail = 0;
function check(name: string, ok: boolean, info: unknown = '') { if (ok) { pass++; console.log('PASS ' + name); } else { fail++; console.log('FAIL ' + name + '  ' + JSON.stringify(info)); } }

const passwords = new Map<string, string>();
let seq = 7;
const rpc = (token: string | null) => async (name: string, args: Record<string, unknown>) => {
  const named = Object.entries(args).map(([k, v]) => k + ' => ' + lit(v)).join(', ');
  const pre = token ? `select set_config('request.jwt.claims', ${lit(JSON.stringify({ sub: token.split(':')[0], aal: token.split(':')[1], role: 'authenticated' }))}, false); set role authenticated; ` : '';
  try {
    const out = sql(`${pre}select to_jsonb(public.${name}(${named}));`);
    const lines = out.split('\n'); return { data: JSON.parse(lines[lines.length - 1] || 'null'), error: null };
  } catch (e: any) { const m = String(e.stderr || e.message).match(/ERROR:\s+(.*)/); return { data: null, error: { message: m ? m[1] : 'error' } }; }
};
const deps: Deps = {
  callerRpc: (token, name, args) => rpc(token)(name, args),
  serviceRpc: (name, args) => rpc(null)(name, args),
  async createLogin() { return { id: null, exists: true, error: null }; },
  async createLoginWithPassword(email, password) {
    if (sql(`select count(*) from auth.users where lower(email) = lower(${lit(email)})`) !== '0') return { id: null, exists: true, error: null };
    const id = sql(`insert into auth.users (id, email, email_confirmed_at, created_at) values (gen_random_uuid(), ${lit(email)}, now(), now()) returning id`);
    passwords.set(id, password); return { id, exists: false, error: null };
  },
  async setPassword(id, password) { passwords.set(id, password); return null; },
  async deleteLogin(id) { sql(`delete from auth.users where id = ${lit(id)}`); },
  async setupCode() { return null; },
  randomInt(max) { seq = (seq * 1103515245 + 12345) % 2147483648; return seq % max; },
};
async function call(token: string | null, body: unknown) {
  const h: Record<string, string> = { 'Content-Type': 'application/json' };
  if (token) h.Authorization = 'Bearer ' + token;
  const r = await handle(new Request('https://x/functions/v1/team', { method: 'POST', headers: h, body: JSON.stringify(body) }), deps);
  return { status: r.status, json: await r.json() };
}
const F2 = FOUNDER + ':aal2';
// India's country defaults, as the live database has them (the shop maker needs them).
sql(`insert into public.country_defaults (country_code, currency_code, currency_minor_unit, currency_symbol, locale, default_timezone, date_format, tax_system, tax_label, prices_include_tax, receipt_title, default_taxes)
values ('IN','INR',2,'₹','en-IN','Asia/Kolkata','DD/MM/YYYY','gst','GST',false,'Tax invoice','[{"name":"CGST","bp":250},{"name":"SGST","bp":250}]') on conflict do nothing`);
const PW = /^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$/;

// ---- the one-time password ----
const p1 = handoutPassword(deps), p2 = handoutPassword(deps);
check('one-time password: 12 signs, 3 groups, no look-alike letters', PW.test(p1) && !/[01OIL]/.test(p1), p1);
check('two one-time passwords differ', p1 !== p2);
check('own password rules: short, no number, or the handed-out one are refused', !!ownPasswordProblem('short1') && !!ownPasswordProblem('onlyletterslong') && !!ownPasswordProblem(p1) && ownPasswordProblem('Meena2026kiro') === '');

// ---- founder makes a team login ----
let r = await call(F2, { action: 'team_login', username: 'Ravi.Sales', name: 'Ravi', role: 'cmo' });
check('founder makes a username login: 200 with username and one password', r.status === 200 && r.json.username === 'ravi.sales' && PW.test(r.json.password), r);
const ravi = sql(`select id from auth.users where email = 'ravi.sales@team.kirobill.com'`);
check('login is ravi.sales@team.kirobill.com (no real mailbox), with that password', !!ravi && passwords.get(ravi) === r.json.password);
check('role saved, must set own password', sql(`select role || ',' || must_change_password from public.platform_admins where user_id = '${ravi}'`) === 'cmo,true');
check('MUST REFUSE: portal gives nothing until the person sets their own password', (await rpc(ravi + ':aal2')('admin_me', {})).error !== null);
r = await call(F2, { action: 'team_login', username: 'ravi.sales', name: 'Ravi 2', role: 'cmo' });
check('MUST REFUSE: the same username twice', r.status === 400 && /taken/.test(r.json.error), r);
r = await call(F2, { action: 'team_login', username: 'a b', name: 'X', role: 'cmo' });
check('MUST REFUSE: a username with a space', r.status === 400, r);
r = await call(FOUNDER + ':aal1', { action: 'team_login', username: 'nocode', name: 'X', role: 'cmo' });
check('MUST REFUSE: founder without the authenticator code', r.status === 403 && sql(`select count(*) from auth.users where email = 'nocode@team.kirobill.com'`) === '0', r);
r = await call(OWNER + ':aal2', { action: 'team_login', username: 'owner2', name: 'X', role: 'founder' });
check('MUST REFUSE: a shop owner makes a team login', r.status === 403, r);

// ---- first sign-in: own password ----
r = await call(ravi + ':aal1', { action: 'own_password', password: 'short' });
check('MUST REFUSE: a weak own password', r.status === 400 && sql(`select must_change_password from public.platform_admins where user_id = '${ravi}'`) === 't', r);
check('MUST REFUSE: clearing the flag without setting a password (straight to the database)', trySql(`select set_config('request.jwt.claims', '{"sub":"${ravi}","aal":"aal1","role":"authenticated"}', false); set role authenticated; select public.team_password_changed('${ravi}')`) !== null
  && sql(`select must_change_password from public.platform_admins where user_id = '${ravi}'`) === 't');
r = await call(ravi + ':aal1', { action: 'own_password', password: 'RaviSells2026' });
check('own password set: the server sets it and clears the flag', r.status === 200 && passwords.get(ravi) === 'RaviSells2026' && sql(`select must_change_password from public.platform_admins where user_id = '${ravi}'`) === 'f', r);
check('now the portal opens for them (with the authenticator code)', (await rpc(ravi + ':aal2')('platform_role', {})).data === 'cmo');
r = await call(OWNER + ':aal1', { action: 'own_password', password: 'OwnerPass2026' });
check('MUST REFUSE: a shop owner uses the team password action', r.status === 403, r);

// ---- forgotten password ----
const ceo = await call(F2, { action: 'team_login', username: 'asha', name: 'Asha', role: 'ceo' });
const asha = sql(`select id from auth.users where email = 'asha@team.kirobill.com'`);
r = await call(F2, { action: 'team_reset', user_id: ravi });
check('founder gives a new one-time password; they must change it again', r.status === 200 && PW.test(r.json.password) && passwords.get(ravi) === r.json.password && sql(`select must_change_password from public.platform_admins where user_id = '${ravi}'`) === 't', r);
sql(`update public.platform_admins set must_change_password = false where user_id = '${asha}'`);
r = await call(asha + ':aal2', { action: 'team_reset', user_id: ravi });
check('MUST REFUSE: a CEO resets someone\'s password', r.status === 403, r);
r = await call(F2, { action: 'team_reset', user_id: FOUNDER });
check('MUST REFUSE: reset for a login that is not a username login', r.status === 400, r);

// ---- demos ----
r = await call(asha + ':aal2', { action: 'demo_create', shop: 'Meena Tiffins', country: 'IN', type: 'restaurant', days: 7, note: 'Visit on Monday' });
check('CEO makes a demo: username demoNNNN, one password, shop number', r.status === 200 && /^demo[0-9]{4}$/.test(r.json.username) && PW.test(r.json.password) && /^KR-/.test(r.json.shop_no || ''), r);
const demo = r.json, demoUser = sql(`select id from auth.users where email = ${lit(demo.username + '@demo.kirobill.com')}`);
const demoCo = sql(`select company_id from public.demo_logins where username = ${lit(demo.username)}`);
check('demo shop is marked demo, Pro, ends in 7 days', sql(`select c.is_demo || ',' || s.plan_code || ',' || s.status || ',' || (s.current_period_end between now() + interval '6 days 23 hours' and now() + interval '7 days 1 minute') from public.companies c join public.subscriptions s on s.company_id = c.id where c.id = '${demoCo}'`) === 'true,pro,trial,true');
check('the demo login opens its shop as the owner', (await rpc(demoUser + ':aal1')('my_role_in', { p_company: demoCo })).data === 'owner');
check('the demo login knows it is a demo', (await rpc(demoUser + ':aal1')('my_login_status', {})).data.kind === 'demo');
check('MUST REFUSE: a demo shop connects a payment account', trySql(`insert into public.shop_payment_accounts (company_id, key_id, mode, secret_id, connected_by) values ('${demoCo}', 'rzp_test_ABCDEFGH12', 'test', gen_random_uuid(), '${demoUser}')`) !== null);
const team = sql(`insert into auth.users (id, email, email_confirmed_at) values (gen_random_uuid(), 'tm@team.kirobill.com', now()) returning id`);
sql(`insert into public.platform_admins (user_id, role, name) values ('${team}', 'team', 'Teja')`);
r = await call(team + ':aal2', { action: 'demo_create', shop: '', country: 'IN', type: 'cafe', days: 3, note: '' });
check('a team member makes a demo too', r.status === 200 && /^demo/.test(r.json.username), r);
r = await call(asha + ':aal2', { action: 'demo_create', shop: 'X', country: 'IN', type: 'restaurant', days: 30, note: '' });
check('MUST REFUSE: a demo longer than 14 days', r.status === 400, r);
r = await call(OWNER + ':aal2', { action: 'demo_create', shop: 'X', country: 'IN', type: 'restaurant', days: 3, note: '' });
check('MUST REFUSE: a shop owner makes a demo', r.status === 403, r);
check('MUST REFUSE: anyone calls the demo shop maker directly', trySql(`select set_config('request.jwt.claims', '{"sub":"${OWNER}","aal":"aal2","role":"authenticated"}', false); set role authenticated; select public.admin_create_demo_shop('{}'::jsonb, 'x')`) !== null);
const list = (await rpc(asha + ':aal2')('admin_demos', {})).data;
check('the team sees its demos', Array.isArray(list) ? list.length >= 2 : sql(`select count(*) from public.demo_logins`) >= '2', list);
r = await call(asha + ':aal2', { action: 'demo_reset', company_id: demoCo });
check('new password for a demo', r.status === 200 && PW.test(r.json.password) && passwords.get(demoUser) === r.json.password && r.json.password !== demo.password, r);
const end = await rpc(asha + ':aal2')('admin_end_demo', { p_company: demoCo });
check('end a demo: the shop stops at once', !end.error && sql(`select public.company_active('${demoCo}')`) === 'f', end);
r = await call(asha + ':aal2', { action: 'demo_reset', company_id: demoCo });
check('MUST REFUSE: a new password for an ended demo', r.status === 400 && /ended/.test(r.json.error), r);
check('the demo login is told its demo has ended', (await rpc(demoUser + ':aal1')('my_login_status', {})).data.ended === true);
check('portal log has the team and demo steps', sql(`select count(*) from public.platform_admin_audit where action in ('team login made','team password set','team password reset','demo made','demo ended','demo password reset')`) >= '6');

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

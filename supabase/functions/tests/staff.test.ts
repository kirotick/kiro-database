// Tests the "staff" sign-in function (0025) against the REAL local Postgres: username + 6-digit passcode, the lock
// after 5 wrong passcodes, the account made and linked once, and a one-time sign-in token.
// Run: node --experimental-strip-types functions/tests/staff.test.ts   (PGHOST/PGPORT/PGUSER set; after 10_backend)
import { execFileSync } from 'node:child_process';
import { handle, loginEmail, type Deps } from '../staff/core.ts';

const OWNER = '00000000-0000-0000-0000-0000000000a1';
function sql(q: string): string { return execFileSync('psql', ['-X', '-q', '-t', '-A', '-v', 'ON_ERROR_STOP=1', '-c', q], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim(); }
function lit(v: unknown): string { if (v === null || v === undefined) return 'null'; const tag = '$q' + Math.random().toString(36).slice(2, 8) + '$'; return tag + String(v) + tag; }
let pass = 0, fail = 0;
function check(name: string, ok: boolean, info: unknown = '') { if (ok) { pass++; console.log('PASS ' + name); } else { fail++; console.log('FAIL ' + name + '  ' + JSON.stringify(info)); } }
const rpc = (token: string | null) => async (name: string, args: Record<string, unknown>) => {
  const named = Object.entries(args).map(([k, v]) => k + ' => ' + lit(v)).join(', ');
  const pre = token ? `select set_config('request.jwt.claims', ${lit(JSON.stringify({ sub: token, aal: 'aal1', role: 'authenticated' }))}, false); set role authenticated; ` : '';
  try { const out = sql(`${pre}select to_jsonb(public.${name}(${named}));`); const l = out.split('\n'); return { data: JSON.parse(l[l.length - 1] || 'null'), error: null }; }
  catch (e: any) { const m = String(e.stderr || e.message).match(/ERROR:\s+(.*)/); return { data: null, error: { message: m ? m[1] : 'error' } }; }
};
let made = 0, tokens: string[] = [], failCreate = false;
const deps: Deps = {
  serviceRpc: (name, args) => rpc(null)(name, args),
  async createLogin(email) {
    if (failCreate) return { id: null, exists: false, error: 'boom' };
    if (sql(`select count(*) from auth.users where lower(email) = lower(${lit(email)})`) !== '0') return { id: null, exists: true, error: null };
    made++; const id = sql(`insert into auth.users (id, email, email_confirmed_at, created_at) values (gen_random_uuid(), ${lit(email)}, now(), now()) returning id`); return { id, exists: false, error: null };
  },
  async findLogin(email) { const r = await rpc(null)('staff_login_user_id', { p_email: email }); return (r.data as string) || null; },
  async signInToken(email) { const t = 'tok-' + email + '-' + tokens.length; tokens.push(t); return t; },
};
async function call(body: unknown, method = 'POST') {
  const r = await handle(new Request('https://x/functions/v1/staff', { method, headers: { 'Content-Type': 'application/json' }, body: method === 'POST' ? JSON.stringify(body) : undefined }), deps);
  return { status: r.status, json: method === 'OPTIONS' ? null : await r.json() };
}
// Shop A (from 10_backend_tests) and a cashier login made by its owner.
const CO = sql(`select company_id from public.staff where user_id = '${OWNER}' limit 1`);
const mk = (await rpc(OWNER)('staff_make_login', { p_company: CO, p_app_id: 'fn-meena', p_name: 'Meena Rao', p_role: 'cashier' })).data as any;
check('owner made a login for the test', !!mk && /^[0-9]{6}$/.test(mk.passcode), mk);
const U = mk.username, PC = mk.passcode, WRONG = PC === '246813' ? '246814' : '246813';

check('OPTIONS answers for the browser', (await call(null, 'OPTIONS')).status === 200);
check('MUST REFUSE: GET', (await call(null, 'GET')).status === 405);
let r = await call({ username: 'x', passcode: '123456' });
check('MUST REFUSE: a username that is not one', r.status === 400 && /username/.test(r.json.error), r);
r = await call({ username: U, passcode: '12a456' });
check('MUST REFUSE: a passcode that is not 6 numbers', r.status === 400 && /6 numbers/.test(r.json.error), r);
r = await call('not json at all'.repeat(100));
check('MUST REFUSE: a huge body', r.status === 413, r.status);
r = await call({ username: 'nobody42', passcode: '135790' });
check('MUST REFUSE: unknown username, same words as a wrong passcode', r.status === 401 && r.json.error === 'The username or passcode is wrong.', r);
r = await call({ username: U, passcode: WRONG });
check('MUST REFUSE: wrong passcode, no token', r.status === 401 && !r.json.token_hash, r);
check('no account is made on a wrong passcode', made === 0);

r = await call({ username: ' ' + U.toUpperCase() + ' ', passcode: PC.slice(0, 3) + ' ' + PC.slice(3) });
check('right passcode (any case, spaces ignored): signed in with a one-time token', r.status === 200 && r.json.ok && /^tok-/.test(r.json.token_hash), r);
check('it says which shop, role and name', r.json.company_id === CO && r.json.role === 'cashier' && r.json.name === 'Meena Rao' && r.json.app_id === 'fn-meena' && r.json.shop_active === true, r.json);
const sid = sql(`select id from public.staff where username = ${lit(U)}`);
const uid = sql(`select user_id from public.staff where username = ${lit(U)}`);
check('an account was made once and linked', made === 1 && uid !== '' && sql(`select email from auth.users where id = ${lit(uid)}`) === loginEmail(sid));
r = await call({ username: U, passcode: PC });
check('signing in again uses the same account', r.status === 200 && made === 1 && sql(`select user_id from public.staff where username = ${lit(U)}`) === uid);
check('each sign-in gets a new token', tokens.length === 2 && tokens[0] !== tokens[1]);
check('the token is never the passcode', !tokens.some((t) => t.includes(PC)));

// lock after 5 wrong
let last: any = null;
for (let i = 0; i < 5; i++) last = await call({ username: U, passcode: WRONG });
check('5 wrong passcodes lock the login (423, plain words)', last.status === 423 && /locked for 15 minutes/.test(last.json.error), last);
r = await call({ username: U, passcode: PC });
check('MUST REFUSE: the right passcode while locked', r.status === 423 && !r.json.token_hash, r);
const before = tokens.length;
await rpc(OWNER)('staff_login_action', { p_company: CO, p_app_id: 'fn-meena', p_action: 'unlock' });
r = await call({ username: U, passcode: PC });
check('after the owner unlocks: signs in', r.status === 200 && tokens.length === before + 1, r);
// tries-left hint near the end
await call({ username: U, passcode: WRONG }); await call({ username: U, passcode: WRONG });
r = await call({ username: U, passcode: WRONG });
check('two tries before the lock it says so', r.status === 401 && /2 tries left/.test(r.json.error), r.json);
await call({ username: U, passcode: PC });

// a retry after a cut connection: the account exists but was not linked
const mk2 = (await rpc(OWNER)('staff_make_login', { p_company: CO, p_app_id: 'fn-kiran', p_name: 'Kiran', p_role: 'kitchen' })).data as any;
const sid2 = sql(`select id from public.staff where username = ${lit(mk2.username)}`);
sql(`insert into auth.users (id, email, email_confirmed_at, created_at) values (gen_random_uuid(), ${lit(loginEmail(sid2))}, now(), now())`);
r = await call({ username: mk2.username, passcode: mk2.passcode });
check('account already there (cut connection): found and linked, no second account', r.status === 200 && sql(`select count(*) from auth.users where email = ${lit(loginEmail(sid2))}`) === '1'
  && sql(`select user_id from public.staff where id = ${lit(sid2)}`) !== '', r);
// the server cannot make the account
failCreate = true;
const mk3 = (await rpc(OWNER)('staff_make_login', { p_company: CO, p_app_id: 'fn-lata', p_name: 'Lata', p_role: 'waiter' })).data as any;
r = await call({ username: mk3.username, passcode: mk3.passcode });
check('server problem making the account: plain words, no token', r.status === 500 && !r.json.token_hash && /Try again/.test(r.json.error), r);
failCreate = false;
// ended login
await rpc(OWNER)('staff_login_action', { p_company: CO, p_app_id: 'fn-meena', p_action: 'end' });
r = await call({ username: U, passcode: PC });
check('MUST REFUSE: a login the owner ended', r.status === 401 && !r.json.token_hash, r);

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

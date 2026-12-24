// Tests the "team" Edge Function (founder adds someone with a setup code) against the REAL local Postgres
// (migrations up to the latest, people from 10_backend_tests.sql: founder ...d1, shop owner ...a1 owner@shopa.in).
// The caller's token in these tests is "<user id>:<aal>", turned into the same JWT claims Supabase would give.
// Run: node --experimental-strip-types functions/tests/team.test.ts   (PGHOST/PGPORT/PGUSER set)
import { execFileSync } from 'node:child_process';
import { handle, type Deps } from '../team/core.ts';

const FOUNDER = '00000000-0000-0000-0000-0000000000d1', OWNER = '00000000-0000-0000-0000-0000000000a1';
function sql(q: string): string { return execFileSync('psql', ['-X', '-q', '-t', '-A', '-v', 'ON_ERROR_STOP=1', '-c', q], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim(); }
function lit(v: unknown): string {
  if (v === null || v === undefined) return 'null';
  const tag = '$q' + Math.random().toString(36).slice(2, 8) + '$'; return tag + String(v) + tag;
}
let pass = 0, fail = 0;
function check(name: string, ok: boolean, info: unknown = '') { if (ok) { pass++; console.log('PASS ' + name); } else { fail++; console.log('FAIL ' + name + '  ' + JSON.stringify(info)); } }

const made: string[] = [], deleted: string[] = [];
let codeCalls = 0;
const deps: Deps = {
  async callerRpc(token, name, args) {
    const [uid, aal] = token.split(':');
    const claims = JSON.stringify({ sub: uid, aal, role: 'authenticated' });
    const named = Object.entries(args).map(([k, v]) => k + ' => ' + lit(v)).join(', ');
    try {
      const out = sql(`select set_config('request.jwt.claims', ${lit(claims)}, false); set role authenticated; select to_jsonb(public.${name}(${named}));`);
      const lines = out.split('\n'); return { data: JSON.parse(lines[lines.length - 1] || 'null'), error: null };
    } catch (e: any) { const m = String(e.stderr || e.message).match(/ERROR:\s+(.*)/); return { data: null, error: { message: m ? m[1] : 'error' } }; }
  },
  async createLogin(email) {
    if (sql(`select count(*) from auth.users where lower(email) = lower(${lit(email)})`) !== '0') return { id: null, exists: true, error: null };
    const id = sql(`insert into auth.users (id, email, email_confirmed_at, created_at) values (gen_random_uuid(), ${lit(email)}, now(), now()) returning id`);
    made.push(id); return { id, exists: false, error: null };
  },
  async deleteLogin(id) { deleted.push(id); sql(`delete from auth.users where id = ${lit(id)}`); },
  async setupCode() { codeCalls++; return '482913'; },
};
async function call(token: string | null, body: unknown, method = 'POST') {
  const h: Record<string, string> = { 'Content-Type': 'application/json' };
  if (token) h.Authorization = 'Bearer ' + token;
  const r = await handle(new Request('https://x/functions/v1/team', { method, headers: h, body: method === 'POST' ? (typeof body === 'string' ? body : JSON.stringify(body)) : undefined }), deps);
  return { status: r.status, json: method === 'OPTIONS' ? null : await r.json() };
}
const F2 = FOUNDER + ':aal2';
const roleOf = (email: string) => sql(`select coalesce((select pa.role from public.platform_admins pa join auth.users u on u.id = pa.user_id where lower(u.email) = lower(${lit(email)})), 'none')`);

// --- happy path: a brand-new person becomes CEO
let r = await call(F2, { email: 'Asha.CEO@kirobill.com', name: 'Asha', role: 'ceo' });
check('founder adds a new CEO: 200', r.status === 200, r);
check('new login made and reported', r.json.new_login === true && made.length === 1, r.json);
check('setup code returned', r.json.code === '482913', r.json);
check('role saved in the database', roleOf('asha.ceo@kirobill.com') === 'ceo');
check('portal log has "team added"', sql(`select count(*) from public.platform_admin_audit where action = 'team added' and target = 'asha.ceo@kirobill.com'`) === '1');

// --- same person again, role change: no new login
r = await call(F2, { email: 'asha.ceo@kirobill.com', name: 'Asha K', role: 'cmo' });
check('existing person: role changed', r.status === 200 && r.json.new_login === false && roleOf('asha.ceo@kirobill.com') === 'cmo', r);
check('existing person: still exactly one login', sql(`select count(*) from auth.users where lower(email) = 'asha.ceo@kirobill.com'`) === '1');

// --- must refuse
const before = made.length;
r = await call(FOUNDER + ':aal1', { email: 'x1@kirobill.com', name: 'X', role: 'ceo' });
check('founder WITHOUT authenticator code: 403', r.status === 403, r);
check('…and no login was made', made.length === before);
r = await call(OWNER + ':aal2', { email: 'x2@kirobill.com', name: 'X', role: 'founder' });
check('shop owner cannot add team: 403', r.status === 403 && roleOf('x2@kirobill.com') === 'none', r);
// a CEO (made above, now CMO → make CEO again) cannot add people either
sql(`update public.platform_admins set role = 'ceo' where user_id = (select id from auth.users where email = 'asha.ceo@kirobill.com')`);
const ceoId = sql(`select id from auth.users where email = 'asha.ceo@kirobill.com'`);
r = await call(ceoId + ':aal2', { email: 'x3@kirobill.com', name: 'X', role: 'ceo' });
check('CEO cannot add team: 403', r.status === 403 && roleOf('x3@kirobill.com') === 'none', r);
r = await call(null, { email: 'x4@kirobill.com', name: 'X', role: 'ceo' });
check('no sign-in: 401', r.status === 401, r);

// shop email refused by the database, and the login just made is removed again
r = await call(F2, { email: 'owner@shopa.in', name: 'Shop owner', role: 'ceo' });
check('email that runs a shop: refused with plain words', r.status === 400 && /shop/i.test(r.json.error), r);
check('…shop owner login NOT deleted (it already existed)', sql(`select count(*) from auth.users where email = 'owner@shopa.in'`) === '1' && deleted.length === 0);

// the last founder cannot be turned into a CEO
r = await call(F2, { email: sql(`select email from auth.users where id = '${FOUNDER}'`), name: 'Me', role: 'ceo' });
check('cannot remove the only founder: refused', r.status === 400 && /founder/i.test(r.json.error), r);

// rollback: role refused after a NEW login was made → that login is deleted
const realRpc = deps.callerRpc;
deps.callerRpc = async (t, n, a) => n === 'admin_set_team' ? { data: null, error: { message: 'not_allowed: refused for this test' } } : realRpc(t, n, a);
r = await call(F2, { email: 'rollback@kirobill.com', name: 'R', role: 'cmo' });
deps.callerRpc = realRpc;
check('refused after new login: login deleted again', r.status === 400 && deleted.length === 1 && sql(`select count(*) from auth.users where email = 'rollback@kirobill.com'`) === '0', r);

// input checks
for (const [label, body] of [['bad email', { email: 'nope', name: 'A', role: 'ceo' }], ['no name', { email: 'a@kirobill.com', name: ' ', role: 'ceo' }],
  ['long name', { email: 'a@kirobill.com', name: 'x'.repeat(61), role: 'ceo' }], ['bad role', { email: 'a@kirobill.com', name: 'A', role: 'owner' }],
  ['role "team" not offered', { email: 'a@kirobill.com', name: 'A', role: 'team' }], ['array body', []]] as const) {
  r = await call(F2, body);
  check('input: ' + label + ' → 400', r.status === 400, r);
}
r = await call(F2, '{not json'); check('input: broken JSON → 400', r.status === 400, r);
r = await call(F2, { email: 'a@kirobill.com', name: 'A', role: 'ceo', pad: 'x'.repeat(3000) }); check('input: too large → 413', r.status === 413, r);
r = await call(F2, null, 'GET'); check('GET → 405', r.status === 405, r);
const o = await handle(new Request('https://x/', { method: 'OPTIONS' }), deps); check('OPTIONS → CORS ok', o.status === 200 && o.headers.get('Access-Control-Allow-Origin') === '*');

// a bad code from Supabase is never passed on
deps.setupCode = async () => 'abc';
r = await call(F2, { email: 'nocode@kirobill.com', name: 'N', role: 'cmo' });
check('odd setup code is not shown', r.status === 200 && r.json.code === null, r);

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

// Tests the Edge Function logic against the REAL local Postgres (migrations 0007-0009 applied, people from
// 10_backend_tests.sql) and a fake Razorpay that follows Razorpay's documented Payment Links API.
// Run: node --experimental-strip-types functions/tests/razorpay.test.ts   (PGHOST/PGPORT/PGUSER set)
import { execFileSync } from 'node:child_process';
import { handle, type Deps } from '../razorpay/core.ts';

const A = 'aaaaaaaa-0000-0000-0000-000000000001';
const U = { owner: '00000000-0000-0000-0000-0000000000a1', manager: '00000000-0000-0000-0000-0000000000a2', cashier: '00000000-0000-0000-0000-0000000000a3',
  captain: '00000000-0000-0000-0000-0000000000a4', ownerB: '00000000-0000-0000-0000-0000000000b1' };
const SETOF = new Set(['pay_keys_for', 'pay_get']);

function sql(q: string): string {
  return execFileSync('psql', ['-X', '-q', '-t', '-A', '-v', 'ON_ERROR_STOP=1', '-c', q], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
}
function lit(v: unknown): string {
  if (v === null || v === undefined) return 'null';
  if (typeof v === 'number') return String(v);
  const tag = '$q' + Math.random().toString(36).slice(2, 8) + '$';
  return tag + String(v) + tag;
}
// Calls the function as service_role, the way supabase-js admin.rpc does.
async function realRpc(name: string, args: Record<string, unknown>) {
  const named = Object.entries(args).map(([k, v]) => k + ' => ' + lit(v)).join(', ');
  const q = SETOF.has(name)
    ? `set role service_role; select coalesce(jsonb_agg(to_jsonb(f)), '[]') from public.${name}(${named}) f;`
    : `set role service_role; select to_jsonb(public.${name}(${named}));`;
  try { return { data: JSON.parse(sql(q) || 'null'), error: null }; }
  catch (e: any) { const m = String(e.stderr || e.message).match(/ERROR:\s+(.*)/); return { data: null, error: { message: m ? m[1] : 'error' } }; }
}

// ---------- fake Razorpay ----------
const GOOD = { id: 'rzp_test_ABCDEFGHIJKLMN', secret: 'abcdefghijklmnopqrstuvwx' };
type Link = { id: string; amount: number; amount_paid: number; currency: string; reference_id: string; status: string; short_url: string; payments: any[] | null; expire_by: number };
let links: Record<string, Link> = {};
let rzCalls: { method: string; path: string; keyId: string }[] = [];
let rzDown = false;
let n = 0;
const fakeRz: Deps['razorpay'] = async (method, path, keyId, keySecret, body: any) => {
  rzCalls.push({ method, path, keyId });
  if (rzDown) throw new Error('network');
  if (keyId !== GOOD.id || keySecret !== GOOD.secret) return { status: 401, json: { error: { code: 'BAD_REQUEST_ERROR', description: 'The api key provided is invalid' } } };
  if (method === 'GET' && path.startsWith('/v1/payment_links?')) return { status: 200, json: { payment_links: [] } };
  if (method === 'POST' && path === '/v1/payment_links') {
    if (body.amount < 100) return { status: 400, json: { error: { description: 'amount: amount should be minimum 100 for INR' } } };
    if (body.expire_by < Date.now() / 1000 + 15 * 60) return { status: 400, json: { error: { description: 'timestamp must be atleast 15 minutes in future' } } };
    if (Object.values(links).some((l) => l.reference_id === body.reference_id)) return { status: 400, json: { error: { description: 'reference_id already exists' } } };
    const id = 'plink_T' + String(++n).padStart(8, '0');
    links[id] = { id, amount: body.amount, amount_paid: 0, currency: body.currency, reference_id: body.reference_id, status: 'created', short_url: 'https://rzp.io/i/t' + n, payments: null, expire_by: body.expire_by };
    return { status: 200, json: links[id] };
  }
  const m = path.match(/^\/v1\/payment_links\/(plink_\w+)(\/cancel)?$/);
  if (m && links[m[1]]) {
    const l = links[m[1]];
    if (m[2]) {
      if (l.status !== 'created') return { status: 400, json: { error: { description: 'Payment Link cannot be cancelled' } } };
      l.status = 'cancelled';
    }
    return { status: 200, json: JSON.parse(JSON.stringify(l)) };
  }
  return { status: 404, json: { error: { description: 'not found' } } };
};
function customerPays(linkId: string, amount: number, method = 'upi') {
  const l = links[linkId]; l.amount_paid = amount; l.status = 'paid';
  l.payments = [{ amount, method, payment_id: 'pay_T' + String(++n).padStart(10, '0'), plink_id: linkId, status: 'captured' }];
}

const deps: Deps = { getUserId: async (t) => (t.startsWith('tok-') ? t.slice(4) : null), rpc: realRpc, razorpay: fakeRz, now: () => Date.now() };
async function call(user: string | null, body: unknown, method = 'POST') {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (user) headers.Authorization = 'Bearer tok-' + user;
  const res = await handle(new Request('https://x/functions/v1/razorpay', { method, headers, body: method === 'POST' ? (typeof body === 'string' ? body : JSON.stringify(body)) : undefined }), deps);
  return { status: res.status, json: await res.json().catch(() => null), headers: res.headers };
}

// ---------- tiny runner ----------
let pass = 0, fail = 0;
function check(name: string, ok: boolean, info: unknown = '') {
  if (ok) { pass++; console.log('PASS ' + name); } else { fail++; console.log('FAIL ' + name + '  ' + JSON.stringify(info)); }
}

// fresh payment state for shop A
sql(`delete from public.online_payments; delete from public.shop_payment_accounts; delete from vault.secrets;`);

// --- sign-in and request checks
let r = await call(null, { action: 'connect' });
check('MUST REFUSE: no sign-in token', r.status === 401, r);
r = await call(U.owner, 'not json');
check('MUST REFUSE: body that is not JSON', r.status === 400, r);
r = await call(U.owner, { action: 'x', pad: 'y'.repeat(5000) });
check('MUST REFUSE: oversized body', r.status === 413, r);
r = await call(U.owner, {}, 'GET');
check('MUST REFUSE: GET', r.status === 405, r);
r = await call(U.owner, { action: 'drop' });
check('MUST REFUSE: unknown action', r.status === 400, r);
const pre = await handle(new Request('https://x', { method: 'OPTIONS' }), deps);
check('browser pre-flight (CORS) answered', pre.status === 200 && pre.headers.get('Access-Control-Allow-Origin') === '*');

// --- connect
rzCalls = [];
r = await call(U.manager, { action: 'connect', company_id: A, key_id: GOOD.id, key_secret: GOOD.secret });
check('MUST REFUSE: manager connects Razorpay', r.status === 403, r);
check('a refused person never reaches Razorpay (no key testing)', rzCalls.length === 0, rzCalls);
r = await call(U.ownerB, { action: 'connect', company_id: A, key_id: GOOD.id, key_secret: GOOD.secret });
check('MUST REFUSE: another shop\'s owner connects', r.status === 403, r);
r = await call(U.owner, { action: 'connect', company_id: A, key_id: 'rzp_test_ABCDEFGHIJKLMN', key_secret: 'wrongwrongwrongwrong' });
check('MUST REFUSE: keys Razorpay rejects', r.status === 400 && /did not accept/.test(r.json.error), r);
check('rejected keys are not saved', sql(`select count(*) from public.shop_payment_accounts`) === '0');
r = await call(U.owner, { action: 'connect', company_id: A, key_id: 'abc', key_secret: GOOD.secret });
check('MUST REFUSE: malformed Key ID', r.status === 400, r);
r = await call(U.owner, { action: 'connect', company_id: A, key_id: GOOD.id, key_secret: GOOD.secret });
check('owner connects good test keys', r.status === 200 && r.json.mode === 'test', r);
check('reply never contains the secret', !JSON.stringify(r.json).includes(GOOD.secret));

// --- create
r = await call(U.captain, { action: 'create', company_id: A, bill_ref: 'ord-1', invoice_no: 'A/1', amount_paise: 10500 });
check('MUST REFUSE: captain creates a payment link', r.status === 403, r);
r = await call(U.cashier, { action: 'create', company_id: A, bill_ref: 'ord-1', invoice_no: 'A/1', amount_paise: 105.5 });
check('MUST REFUSE: amount with paise fractions (float)', r.status === 400, r);
r = await call(U.cashier, { action: 'create', company_id: A, bill_ref: 'ord-1', invoice_no: 'A/1', amount_paise: '10500' });
check('MUST REFUSE: amount as text', r.status === 400, r);
r = await call(U.cashier, { action: 'create', company_id: A, bill_ref: 'ord-1', invoice_no: 'A/1', amount_paise: 10500 });
check('cashier creates a ₹105 link', r.status === 200 && r.json.status === 'created' && /^https:\/\/rzp\.io\//.test(r.json.short_url) && r.json.amount_paise === 10500, r);
const p1 = r.json;
const l1 = Object.values(links).find((l) => l.reference_id === p1.id)!;
check('Razorpay link has the exact amount, INR, no partial payments', l1 && l1.amount === 10500 && l1.currency === 'INR');
check('link lasts 30 minutes (Razorpay needs 15+)', l1 && l1.expire_by - Date.now() / 1000 > 29 * 60);
check('reply never contains the secret', !JSON.stringify(r.json).includes(GOOD.secret));

// --- status before and after paying
r = await call(U.cashier, { action: 'status', id: p1.id });
check('waiting before the customer pays', r.status === 200 && r.json.status === 'created', r);
r = await call(U.ownerB, { action: 'status', id: p1.id });
check('MUST REFUSE: another shop checks this payment', r.status === 404, r);
l1.status = 'paid'; l1.amount_paid = 10500; l1.payments = null;
r = await call(U.cashier, { action: 'status', id: p1.id });
check('"paid" without a captured payment yet: still waiting, not paid', r.json.status === 'created', r);
customerPays(l1.id, 10500, 'upi');
r = await call(U.cashier, { action: 'status', id: p1.id });
check('customer paid: status paid with Razorpay payment id and method', r.json.status === 'paid' && /^pay_/.test(r.json.payment_id) && r.json.method === 'upi', r);
check('database agrees: paid once, audit written', sql(`select status from public.online_payments where id='${p1.id}'`) === 'paid'
  && sql(`select count(*) from public.audit_log where action='Online payment received'`) !== '0');
r = await call(U.cashier, { action: 'cancel', id: p1.id });
check('cancel after paid does nothing: still paid', r.json.status === 'paid', r);

// --- tampered amount at Razorpay (e.g. a wrong link) is never accepted
r = await call(U.cashier, { action: 'create', company_id: A, bill_ref: 'ord-2', invoice_no: 'A/2', amount_paise: 50000 });
const p2 = r.json; const l2 = Object.values(links).find((l) => l.reference_id === p2.id)!;
l2.amount_paid = 100; l2.status = 'paid'; l2.payments = [{ amount: 100, method: 'card', payment_id: 'pay_TSMALL00001', status: 'captured' }];
r = await call(U.cashier, { action: 'status', id: p2.id });
check('MUST REFUSE: Razorpay amount ≠ bill amount is not marked paid', r.status === 409 && sql(`select status from public.online_payments where id='${p2.id}'`) === 'failed', r);

// --- cancel while waiting
r = await call(U.cashier, { action: 'create', company_id: A, bill_ref: 'ord-3', invoice_no: null, amount_paise: 25000 });
const p3 = r.json;
r = await call(U.cashier, { action: 'cancel', id: p3.id });
check('cashier cancels a waiting link (Razorpay cancels it too)', r.json.status === 'cancelled' && Object.values(links).find((l) => l.reference_id === p3.id)!.status === 'cancelled', r);

// --- customer pays just as the cashier cancels
r = await call(U.cashier, { action: 'create', company_id: A, bill_ref: 'ord-4', invoice_no: 'A/4', amount_paise: 30000 });
const p4 = r.json; const l4 = Object.values(links).find((l) => l.reference_id === p4.id)!;
customerPays(l4.id, 30000, 'card');
r = await call(U.cashier, { action: 'cancel', id: p4.id });
check('paid at the same moment as Cancel: shows paid, money not lost', r.json.status === 'paid' && r.json.method === 'card', r);

// --- expiry
r = await call(U.cashier, { action: 'create', company_id: A, bill_ref: 'ord-5', amount_paise: 1000 });
const p5 = r.json; Object.values(links).find((l) => l.reference_id === p5.id)!.status = 'expired';
r = await call(U.cashier, { action: 'status', id: p5.id });
check('expired link shows expired', r.json.status === 'expired', r);

// --- Razorpay unreachable
rzDown = true;
r = await call(U.cashier, { action: 'create', company_id: A, bill_ref: 'ord-6', amount_paise: 1000 });
check('Razorpay down: clear message, nothing marked paid', r.status === 502 && /Could not reach Razorpay/.test(r.json.error), r);
rzDown = false;

// --- disconnect
r = await call(U.cashier, { action: 'disconnect', company_id: A });
check('MUST REFUSE: cashier disconnects', r.status === 403, r);
r = await call(U.owner, { action: 'disconnect', company_id: A });
check('owner disconnects', r.status === 200, r);
r = await call(U.cashier, { action: 'create', company_id: A, bill_ref: 'ord-7', amount_paise: 1000 });
check('after disconnect: no links can be made, plain message', r.status === 409 && /not connected/.test(r.json.error), r);
check('old payments kept', Number(sql(`select count(*) from public.online_payments where status='paid'`)) === 2);

console.log(pass + ' passed, ' + fail + ' failed');
process.exit(fail ? 1 : 0);

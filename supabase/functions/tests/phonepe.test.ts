// Tests the PhonePe Edge Function logic against the REAL local Postgres (migrations 0007-0015, people from
// 10_backend_tests.sql) and a fake PhonePe that follows PhonePe's documented Standard Checkout v2 API.
// Run: node --experimental-strip-types functions/tests/phonepe.test.ts   (PGHOST/PGPORT/PGUSER set)
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { handle, PHONEPE, type Deps } from '../phonepe/core.ts';

const A = 'aaaaaaaa-0000-0000-0000-000000000001';
const U = { owner: '00000000-0000-0000-0000-0000000000a1', manager: '00000000-0000-0000-0000-0000000000a2', cashier: '00000000-0000-0000-0000-0000000000a3',
  captain: '00000000-0000-0000-0000-0000000000a4', ownerB: '00000000-0000-0000-0000-0000000000b1' };
const SETOF = new Set(['pay_get', 'pp_creds_for', 'pp_find', 'pp_due', 'pay_get_server']);

function sql(q: string): string {
  return execFileSync('psql', ['-X', '-q', '-t', '-A', '-v', 'ON_ERROR_STOP=1', '-c', q], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
}
function lit(v: unknown): string {
  if (v === null || v === undefined) return 'null';
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  const tag = '$q' + Math.random().toString(36).slice(2, 8) + '$';
  return tag + String(v) + tag;
}
async function realRpc(name: string, args: Record<string, unknown>) {
  const named = Object.entries(args).map(([k, v]) => k + ' => ' + lit(v)).join(', ');
  const q = SETOF.has(name)
    ? `set role service_role; select coalesce(jsonb_agg(to_jsonb(f)), '[]') from public.${name}(${named}) f;`
    : `set role service_role; select to_jsonb(public.${name}(${named}));`;
  try { return { data: JSON.parse(sql(q) || 'null'), error: null }; }
  catch (e: any) { const m = String(e.stderr || e.message).match(/ERROR:\s+(.*)/); return { data: null, error: { message: m ? m[1] : 'error' } }; }
}
const hex = (s: string) => createHash('sha256').update(s).digest('hex');

// ---------- fake PhonePe (UAT) ----------
// Made-up test values, built at run time (not secrets; this keeps the secret scanner quiet).
const CRON = 'cron-' + 'z'.repeat(13);
const GOOD = { id: 'TESTCLIENT_KIRO1', version: 1, secret: 'test-' + 's'.repeat(15) };
let clock = Date.parse('2026-12-24T10:00:00Z');
type Order = { merchantOrderId: string; orderId: string; amount: number; state: string; payments: any[]; body: any };
let orders: Record<string, Order> = {};
let calls: { method: string; url: string; auth?: string; body?: string }[] = [];
let tokensIssued = 0, down = false, n = 0, revoked = new Set<string>();
const fakeHttp: Deps['http'] = async (method, url, headers, body) => {
  calls.push({ method, url, auth: headers.Authorization, body });
  if (down) throw new Error('network');
  if (url === PHONEPE.test.auth) {
    const f = new URLSearchParams(body || '');
    if (headers['Content-Type'] !== 'application/x-www-form-urlencoded' || f.get('grant_type') !== 'client_credentials') return { status: 400, json: { code: 'BAD_REQUEST' } };
    if (f.get('client_id') !== GOOD.id || f.get('client_version') !== String(GOOD.version) || f.get('client_secret') !== GOOD.secret) return { status: 401, json: { code: 'UNAUTHORIZED' } };
    const tok = 'eyTOKEN' + String(++tokensIssued).padStart(6, '0');
    return { status: 200, json: { access_token: tok, expires_at: Math.floor(clock / 1000) + 3600, token_type: 'O-Bearer' } };
  }
  if (!url.startsWith(PHONEPE.test.pg)) return { status: 404, json: {} };
  const tok = (headers.Authorization || '').replace(/^O-Bearer /, '');
  if (!/^eyTOKEN\d{6}$/.test(tok) || revoked.has(tok) || !headers.Authorization.startsWith('O-Bearer ')) return { status: 401, json: { code: 'UNAUTHORIZED' } };
  const path = url.slice(PHONEPE.test.pg.length);
  if (method === 'POST' && path === '/checkout/v2/pay') {
    const b = JSON.parse(body || '{}');
    if (!Number.isInteger(b.amount) || b.amount < 100) return { status: 400, json: { code: 'BAD_REQUEST', message: 'amount' } };
    if (b.expireAfter < 300 || b.expireAfter > 3600) return { status: 400, json: { code: 'BAD_REQUEST', message: 'expireAfter' } };
    if (b.paymentFlow?.type !== 'PG_CHECKOUT' || !b.paymentFlow?.merchantUrls?.redirectUrl) return { status: 400, json: { code: 'BAD_REQUEST' } };
    if (orders[b.merchantOrderId]) return { status: 417, json: { code: 'DUPLICATE_ORDER', message: 'Duplicate merchantOrderId' } };
    const orderId = 'OMO' + String(++n).padStart(10, '0');
    orders[b.merchantOrderId] = { merchantOrderId: b.merchantOrderId, orderId, amount: b.amount, state: 'PENDING', payments: [], body: b };
    return { status: 200, json: { orderId, state: 'PENDING', expireAt: clock + b.expireAfter * 1000,
      redirectUrl: 'https://mercury-uat.phonepe.com/transact/uat_v2?token=tk' + n } };
  }
  const m = path.match(/^\/checkout\/v2\/order\/([^/]+)\/status$/);
  if (method === 'GET' && m) {
    const o = orders[decodeURIComponent(m[1])];
    if (!o) return { status: 404, json: { code: 'NOT_FOUND' } };
    return { status: 200, json: { orderId: o.orderId, state: o.state, amount: o.amount, expireAt: 0, newField: { x: 1 }, paymentDetails: o.payments } };
  }
  return { status: 404, json: {} };
};
function customerPays(mo: string, amount?: number, mode = 'UPI_QR') {
  const o = orders[mo]; o.state = 'COMPLETED';
  o.payments = [{ paymentMode: mode, transactionId: 'OM' + String(++n).padStart(12, '0'), timestamp: clock, amount: amount ?? o.amount, state: 'COMPLETED' }];
}

const deps: Deps = {
  getUserId: async (t) => (t.startsWith('tok-') ? t.slice(4) : null), rpc: realRpc, http: fakeHttp,
  sha256hex: async (s) => hex(s), now: () => clock, functionUrl: 'https://x.supabase.co/functions/v1/phonepe', cronSecret: CRON,
};
async function call(user: string | null, body: unknown, method = 'POST') {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (user) headers.Authorization = 'Bearer tok-' + user;
  const res = await handle(new Request('https://x/functions/v1/phonepe', { method, headers, body: method === 'POST' ? (typeof body === 'string' ? body : JSON.stringify(body)) : undefined }), deps);
  return { status: res.status, json: await res.json().catch(() => null), headers: res.headers };
}
async function hook(company: string, auth: string | null, body: unknown) {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (auth !== null) headers.Authorization = auth;
  const res = await handle(new Request('https://x/functions/v1/phonepe?webhook=' + company, { method: 'POST', headers, body: JSON.stringify(body) }), deps);
  return { status: res.status, json: await res.json().catch(() => null) };
}
// Database clock: move every PhonePe payment back in time instead of waiting for real seconds.
function age(id: string, seconds: number) {
  sql(`update public.online_payments set created_at = created_at - interval '${seconds} seconds', next_check_at = next_check_at - interval '${seconds} seconds' where id='${id}'`);
}
const statusCalls = () => calls.filter((c) => c.url.includes('/status')).length;

let pass = 0, fail = 0;
function check(name: string, ok: boolean, info: unknown = '') {
  if (ok) { pass++; console.log('PASS ' + name); } else { fail++; console.log('FAIL ' + name + '  ' + JSON.stringify(info)); }
}

sql(`delete from public.online_payments; delete from public.phonepe_tokens; delete from public.shop_payment_accounts; delete from vault.secrets;`);
const CONNECT = { action: 'connect', company_id: A, client_id: GOOD.id, client_version: 1, client_secret: GOOD.secret, mode: 'test', webhook_username: 'kirohook', webhook_password: 'hookpass-123456' };

// --- requests
let r = await call(null, { action: 'connect' });
check('MUST REFUSE: no sign-in token', r.status === 401, r);
r = await call(U.owner, 'not json');
check('MUST REFUSE: body that is not JSON', r.status === 400, r);
r = await call(U.owner, { action: 'x', pad: 'y'.repeat(5000) });
check('MUST REFUSE: oversized body', r.status === 413, r);
r = await call(U.owner, {}, 'GET');
check('MUST REFUSE: GET', r.status === 405, r);

// --- connect
calls = [];
r = await call(U.manager, CONNECT);
check('MUST REFUSE: manager connects PhonePe', r.status === 403, r);
r = await call(U.ownerB, CONNECT);
check('MUST REFUSE: another shop\'s owner connects', r.status === 403, r);
check('a refused person never reaches PhonePe (no key testing)', calls.length === 0, calls);
r = await call(U.owner, { ...CONNECT, client_secret: 'wrong-' + 'w'.repeat(11) });
check('MUST REFUSE: keys PhonePe rejects', r.status === 400 && /did not accept/.test(r.json.error), r);
check('rejected keys are not saved', sql(`select count(*) from public.shop_payment_accounts`) === '0');
r = await call(U.owner, { ...CONNECT, client_version: 1.5 });
check('MUST REFUSE: Client Version not a whole number', r.status === 400, r);
r = await call(U.owner, { ...CONNECT, webhook_password: 'short' });
check('MUST REFUSE: weak webhook password', r.status === 400, r);
r = await call(U.owner, { ...CONNECT, mode: 'prod' });
check('MUST REFUSE: unknown mode', r.status === 400, r);
calls = [];
r = await call(U.owner, CONNECT);
check('owner connects good UAT keys', r.status === 200 && r.json.provider === 'phonepe' && r.json.mode === 'test', r);
check('connect asks PhonePe UAT token with form fields (not JSON)', calls.length === 1 && calls[0].url === PHONEPE.test.auth && /grant_type=client_credentials/.test(calls[0].body || ''), calls);
check('reply gives the webhook URL for the PhonePe dashboard', r.json.webhook_url === 'https://x.supabase.co/functions/v1/phonepe?webhook=' + A, r.json);
check('reply never contains the secret or webhook password', !JSON.stringify(r.json).includes(GOOD.secret) && !JSON.stringify(r.json).includes('hookpass'));
check('secret is in Vault, not in the table', sql(`select count(*) from vault.secrets where secret = '${GOOD.secret}'`) === '1'
  && sql(`select count(*) from public.shop_payment_accounts where key_id = '${GOOD.id}' and secret_id is not null`) === '1');
check('webhook password is not stored, only SHA256(username:password)', sql(`select webhook_hash from public.shop_payment_accounts`) === hex('kirohook:hookpass-123456'));
check('MUST REFUSE: cashier reads the webhook hash or token directly',
  (() => { try { sql(`set role authenticated; select webhook_hash from public.shop_payment_accounts`); return false; } catch { return true; } })()
  && (() => { try { sql(`set role authenticated; select * from public.phonepe_tokens`); return false; } catch { return true; } })());

// --- create
r = await call(U.captain, { action: 'create', company_id: A, bill_ref: 'ord-1', invoice_no: 'A/1', amount_paise: 10500 });
check('MUST REFUSE: captain creates a payment', r.status === 403, r);
r = await call(U.cashier, { action: 'create', company_id: A, bill_ref: 'ord-1', invoice_no: 'A/1', amount_paise: 105.5 });
check('MUST REFUSE: amount with paise fractions (float)', r.status === 400, r);
r = await call(U.cashier, { action: 'create', company_id: A, bill_ref: 'ord-1', invoice_no: 'A/1', amount_paise: 99 });
check('MUST REFUSE: below ₹1', r.status === 400, r);
calls = [];
r = await call(U.cashier, { action: 'create', company_id: A, bill_ref: 'ord-1', invoice_no: 'A/1', amount_paise: 10500 });
const p1 = r.json;
check('cashier creates a ₹105 payment page', r.status === 200 && p1.status === 'created' && p1.amount_paise === 10500 && p1.provider === 'phonepe', r);
check('the customer link is PhonePe\'s redirectUrl exactly as received', p1.short_url === 'https://mercury-uat.phonepe.com/transact/uat_v2?token=tk1', p1);
const payCall = calls.find((c) => c.url.endsWith('/checkout/v2/pay'))!;
const sent = JSON.parse(payCall.body!);
check('token reused (connect\'s token, no new auth call)', calls.length === 1 && payCall.auth === 'O-Bearer eyTOKEN000001', calls);
check('pay body follows PhonePe: unique merchantOrderId, paise, PG_CHECKOUT, expireAfter 300-3600, redirectUrl',
  /^KIRO[0-9a-f]{32}$/.test(sent.merchantOrderId) && sent.amount === 10500 && sent.paymentFlow.type === 'PG_CHECKOUT'
  && sent.expireAfter >= 300 && sent.expireAfter <= 3600 && sent.paymentFlow.merchantUrls.redirectUrl === 'https://www.kirobill.com/', sent);
check('no empty or unused fields sent (no metaInfo/udf)', !('metaInfo' in sent) && Object.keys(sent).sort().join() === 'amount,expireAfter,merchantOrderId,paymentFlow', sent);
const mo1 = sent.merchantOrderId;
r = await call(U.cashier, { action: 'create', company_id: A, bill_ref: 'ord-2', amount_paise: 5000 });
const mo2 = JSON.parse(calls.filter((c) => c.url.endsWith('/checkout/v2/pay')).pop()!.body!).merchantOrderId;
check('every payment gets a different merchantOrderId', r.status === 200 && mo2 !== mo1);
const p2 = r.json;

// --- status-check schedule
calls = [];
r = await call(U.cashier, { action: 'status', id: p1.id });
check('first check waits 20 s (PhonePe schedule): no call to PhonePe yet', r.json.status === 'created' && statusCalls() === 0, calls);
age(p1.id, 21);
r = await call(U.cashier, { action: 'status', id: p1.id });
check('after 20 s PhonePe is asked; PENDING stays waiting (never "failed")', r.json.status === 'created' && statusCalls() === 1, r);
check('status call reads loosely (unknown new fields do not break it)', r.status === 200);
r = await call(U.cashier, { action: 'status', id: p1.id });
check('a second tap within 3 s does not call PhonePe again', statusCalls() === 1);
age(p1.id, 3);
customerPays(mo1);
r = await call(U.cashier, { action: 'status', id: p1.id });
check('COMPLETED with exact amount → paid, UPI, PhonePe transaction id kept', r.json.status === 'paid' && r.json.method === 'upi' && /^OM\d{12}$/.test(r.json.payment_id), r);
check('database agrees: paid, audit written', sql(`select status from public.online_payments where id='${p1.id}'`) === 'paid'
  && sql(`select count(*) from public.audit_log where action='Online payment received' and detail like 'PhonePe%'`) !== '0');
r = await call(U.ownerB, { action: 'status', id: p1.id });
check('MUST REFUSE: another shop reads this payment', r.status === 404, r);

// --- wrong amount
age(p2.id, 25);
customerPays(mo2, 4000);
r = await call(U.cashier, { action: 'status', id: p2.id });
check('MUST REFUSE: PhonePe amount ≠ bill amount is not marked paid', r.status === 409 && sql(`select status from public.online_payments where id='${p2.id}'`) === 'failed', r);

// --- FAILED
r = await call(U.cashier, { action: 'create', company_id: A, bill_ref: 'ord-3', amount_paise: 2500 });
const p3 = r.json, mo3 = Object.keys(orders).find((k) => orders[k].amount === 2500)!;
orders[mo3].state = 'FAILED';
age(p3.id, 30);
r = await call(U.cashier, { action: 'status', id: p3.id });
check('FAILED from PhonePe → failed', r.json.status === 'failed', r);
orders[mo3].state = 'COMPLETED'; orders[mo3].payments = [{ paymentMode: 'UPI_QR', transactionId: 'OM999999999999', amount: 2500, state: 'COMPLETED' }];
r = await call(U.cashier, { action: 'status', id: p3.id });
check('final states never change afterwards', r.json.status === 'failed');

// --- token renewal
r = await call(U.cashier, { action: 'create', company_id: A, bill_ref: 'ord-4', amount_paise: 30000 });
const p4 = r.json, mo4 = Object.keys(orders).find((k) => orders[k].amount === 30000)!;
calls = []; clock += 56 * 60_000;      // token has 4 minutes left
age(p4.id, 25);
r = await call(U.cashier, { action: 'status', id: p4.id });
check('token renewed 5 minutes before expires_at (one auth call, then reused)', calls.filter((c) => c.url === PHONEPE.test.auth).length === 1 && r.json.status === 'created', calls);
revoked.add('eyTOKEN' + String(tokensIssued).padStart(6, '0')); calls = [];
age(p4.id, 3);
r = await call(U.cashier, { action: 'status', id: p4.id });
check('a token PhonePe refuses (401) is renewed once and the call repeated', calls.filter((c) => c.url === PHONEPE.test.auth).length === 1 && statusCalls() === 2 && r.status === 200, calls);

// --- webhook
const okBody = { event: 'checkout.order.completed', payload: { merchantOrderId: mo4, orderId: orders[mo4].orderId, state: 'COMPLETED', amount: 30000 } };
let h = await hook(A, null, okBody);
check('MUST REFUSE: webhook without Authorization', h.status === 401, h);
h = await hook(A, hex('kirohook:wrong'), okBody);
check('MUST REFUSE: webhook with wrong SHA256(username:password)', h.status === 401, h);
h = await hook(aaaB(), hex('kirohook:hookpass-123456'), okBody);
check('MUST REFUSE: webhook for a shop without PhonePe', h.status === 404, h);
h = await hook(A, hex('kirohook:hookpass-123456'), okBody);
check('webhook alone does not mark paid: PhonePe status still PENDING, so bill waits', h.status === 200 && sql(`select status from public.online_payments where id='${p4.id}'`) === 'created', h);
customerPays(mo4, 30000, 'CARD');
h = await hook(A, hex('kirohook:hookpass-123456').toUpperCase(), { ...okBody, type: 'IGNORED_OLD_FIELD' });
check('verified webhook confirmed by Status API → paid (card), even before the next scheduled slot', h.status === 200
  && sql(`select status||'/'||method from public.online_payments where id='${p4.id}'`) === 'paid/card', h);
h = await hook(A, 'SHA256 ' + hex('kirohook:hookpass-123456'), okBody);
check('webhook repeated by PhonePe is harmless (still paid once)', h.status === 200 && sql(`select count(*) from public.online_payments where status='paid'`) === '2');
h = await hook(A, hex('kirohook:hookpass-123456'), { event: 'pg.refund.completed', payload: {} });
check('other events are accepted and ignored', h.status === 200 && h.json.ignored === true, h);

// --- reconcile job and "cancel"
r = await call(U.cashier, { action: 'create', company_id: A, bill_ref: 'ord-5', amount_paise: 12300 });
const p5 = r.json, mo5 = Object.keys(orders).find((k) => orders[k].amount === 12300)!;
r = await call(U.cashier, { action: 'cancel', id: p5.id });
check('cancel keeps the payment open (PhonePe has no cancel) and says so', r.json.status === 'created' && r.json.cannot_cancel === true, r);
customerPays(mo5);
age(p5.id, 25);
let res = await handle(new Request('https://x/functions/v1/phonepe?reconcile=1', { method: 'POST', headers: { 'x-kiro-cron': 'nope-nope-nope-nope' } }), deps);
check('MUST REFUSE: reconcile without the job secret', res.status === 401);
res = await handle(new Request('https://x/functions/v1/phonepe?reconcile=1', { method: 'POST', headers: { 'x-kiro-cron': CRON } }), deps);
check('reconcile job finds the late payment and marks it paid', res.status === 200 && sql(`select status from public.online_payments where id='${p5.id}'`) === 'paid');

// --- PhonePe down
down = true;
r = await call(U.cashier, { action: 'create', company_id: A, bill_ref: 'ord-6', amount_paise: 1000 });
check('PhonePe unreachable: clear message, payment row closed as failed', r.status === 502 && /Could not reach PhonePe/.test(r.json.error)
  && sql(`select status from public.online_payments where bill_ref='ord-6'`) === 'failed', r);
down = false;

// --- Razorpay is unaffected and switching gateway
check('Razorpay functions cannot read a PhonePe account', sql(`set role service_role; select count(*) from public.pay_keys_for('${A}','${U.owner}')`) === '0');
r = await call(U.manager, { action: 'disconnect', company_id: A });
check('MUST REFUSE: manager disconnects', r.status === 403, r);
r = await call(U.owner, { action: 'disconnect', company_id: A });
check('owner disconnects: account, secret and token removed', r.status === 200 && sql(`select count(*) from public.shop_payment_accounts`) === '0'
  && sql(`select count(*) from vault.secrets`) === '0' && sql(`select count(*) from public.phonepe_tokens`) === '0', r);
check('old payments kept', sql(`select count(*) from public.online_payments where status='paid'`) === '3');

function aaaB() { return sql(`select id from public.companies where id <> '${A}' order by created_at limit 1`) || 'bbbbbbbb-0000-0000-0000-000000000002'; }

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

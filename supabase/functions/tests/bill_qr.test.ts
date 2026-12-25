// Bill QR with tips (0021): the Razorpay function's bill_qr actions against the REAL local Postgres (10_backend_tests.sql
// people) and a fake Razorpay that follows its QR Codes API (create, fetch payments, close).
// Run: node --experimental-strip-types functions/tests/bill_qr.test.ts   (PGHOST/PGPORT/PGUSER set)
import { execFileSync } from 'node:child_process';
import { handle, type Deps } from '../razorpay/core.ts';
const A = 'aaaaaaaa-0000-0000-0000-000000000001';
const U = { owner: '00000000-0000-0000-0000-0000000000a1', manager: '00000000-0000-0000-0000-0000000000a2', cashier: '00000000-0000-0000-0000-0000000000a3',
  captain: '00000000-0000-0000-0000-0000000000a4', ownerB: '00000000-0000-0000-0000-0000000000b1' };
const SETOF = new Set(['pay_keys_for', 'pay_get', 'bq_keys_for']);
function sql(q: string): string { return execFileSync('psql', ['-X', '-q', '-t', '-A', '-v', 'ON_ERROR_STOP=1', '-c', q], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim(); }
function lit(v: unknown): string { if (v === null || v === undefined) return 'null'; if (typeof v === 'number') return String(v); const tag = '$q' + Math.random().toString(36).slice(2, 8) + '$'; return tag + String(v) + tag; }
async function rpc(name: string, args: Record<string, unknown>) {
  const named = Object.entries(args).map(([k, v]) => k + ' => ' + lit(v)).join(', ');
  const q = SETOF.has(name) ? `set role service_role; select coalesce(jsonb_agg(to_jsonb(f)), '[]') from public.${name}(${named}) f;` : `set role service_role; select to_jsonb(public.${name}(${named}));`;
  try { return { data: JSON.parse(sql(q) || 'null'), error: null }; } catch (e: any) { const m = String(e.stderr || e.message).match(/ERROR:\s+(.*)/); return { data: null, error: { message: m ? m[1] : 'error' } }; }
}
// ---------- fake Razorpay QR Codes ----------
const GOOD = { id: 'rzp_test_ABCDEFGHIJKLMN', secret: 'abcdefghijklmnopqrstuvwx' };
let n = 0, qrOff = false; const qrs: Record<string, any> = {}; const calls: string[] = [];
const fakeRz: Deps['razorpay'] = async (method, path, keyId, keySecret, body: any) => {
  calls.push(method + ' ' + path);
  if (keyId !== GOOD.id || keySecret !== GOOD.secret) return { status: 401, json: { error: { description: 'The api key provided is invalid' } } };
  if (method === 'GET' && path.startsWith('/v1/payment_links?')) return { status: 200, json: { payment_links: [] } };
  if (method === 'POST' && path === '/v1/payments/qr_codes') {
    if (qrOff) return { status: 400, json: { error: { description: 'QR code feature is not enabled for this merchant' } } };
    if (body.type !== 'upi_qr' || body.usage !== 'multiple_use' || body.fixed_amount !== false || 'payment_amount' in body || 'close_by' in body) return { status: 400, json: { error: { description: 'bad request' } } };
    const id = 'qr_T' + String(++n).padStart(10, '0');
    qrs[id] = { id, entity: 'qr_code', type: 'upi_qr', usage: 'multiple_use', fixed_amount: false, payment_amount: null, status: 'active', image_url: 'https://rzp.io/i/q' + n, payments_amount_received: 0, payments: [] };
    return { status: 200, json: { ...qrs[id], payments: undefined } };
  }
  let m = path.match(/^\/v1\/payments\/qr_codes\/(qr_\w+)\/payments\?count=100$/);
  if (method === 'GET' && m && qrs[m[1]]) return { status: 200, json: { entity: 'collection', count: qrs[m[1]].payments.length, items: qrs[m[1]].payments } };
  m = path.match(/^\/v1\/payments\/qr_codes\/(qr_\w+)\/close$/);
  if (method === 'POST' && m && qrs[m[1]]) { qrs[m[1]].status = 'closed'; return { status: 200, json: { id: m[1], status: 'closed' } }; }
  return { status: 404, json: { error: { description: 'not found' } } };
};
function pays(qrId: string, amount: number, status = 'captured') { const p = { id: 'pay_Q' + String(++n).padStart(10, '0'), entity: 'payment', amount, currency: 'INR', status, method: 'upi', created_at: Math.floor(Date.now() / 1000) }; qrs[qrId].payments.unshift(p); return p; }
const deps: Deps = { getUserId: async (t) => (t.startsWith('tok-') ? t.slice(4) : null), rpc, razorpay: fakeRz, now: () => Date.now(), image: async () => 'data:image/png;base64,iVBORw0KGgo=' };
async function call(user: string | null, body: unknown) {
  const h: Record<string, string> = { 'Content-Type': 'application/json' }; if (user) h.Authorization = 'Bearer tok-' + user;
  const r = await handle(new Request('https://x/functions/v1/razorpay', { method: 'POST', headers: h, body: JSON.stringify(body) }), deps);
  return { status: r.status, json: await r.json().catch(() => null) };
}
let pass = 0, fail = 0;
function check(name: string, ok: boolean, info: unknown = '') { if (ok) { pass++; console.log('PASS ' + name); } else { fail++; console.log('FAIL ' + name + '  ' + JSON.stringify(info)); } }
const due = (id: string) => sql(`update public.bill_qrs set next_check_at = now() - interval '1 second' where id='${id}'`);

let r = await call(U.owner, { action: 'connect', company_id: A, key_id: GOOD.id, key_secret: GOOD.secret });
check('setup: owner connects Razorpay', r.status === 200, r);
const BILL = { action: 'bill_qr', company_id: A, bill_ref: 'ord_0001', invoice_no: 'A/26-27/0023', table: 'Table 4', captain_id: 'st07', captain_name: 'Ravi', amount_paise: 50000 };

// --- create
r = await call(U.captain, BILL);
check('captain makes the bill QR: open, ₹500, image for printing', r.status === 200 && r.json.status === 'open' && r.json.billPaise === 50000 && r.json.imageData.startsWith('data:image/png') && r.json.captain === 'Ravi', r);
const Q1 = r.json.id, G1 = Object.keys(qrs)[0];
check('Razorpay asked for an OPEN-amount, multiple-use UPI QR', qrs[G1].fixed_amount === false && qrs[G1].usage === 'multiple_use');
r = await call(U.captain, BILL);
check('same bill again: same QR (no second QR)', r.json.id === Q1 && Object.keys(qrs).length === 1, r);
r = await call(U.ownerB, BILL);
check('MUST REFUSE: another shop makes a QR for this shop', r.status === 403 || r.status === 409, r);
r = await call(null, BILL);
check('MUST REFUSE: no sign-in', r.status === 401, r);
r = await call(U.captain, { ...BILL, amount_paise: 50 });
check('MUST REFUSE: under ₹1', r.status === 400, r);

// --- exact payment
r = await call(U.captain, { action: 'bill_qr_status', id: Q1 });
check('nothing paid yet: open, ₹500 due', r.json.status === 'open' && r.json.duePaise === 50000, r);
pays(G1, 50000); due(Q1);
r = await call(U.captain, { action: 'bill_qr_status', id: Q1 });
check('exact ₹500: PAID, no tip, nothing due', r.json.status === 'paid' && r.json.paidPaise === 50000 && r.json.tipPaise === 0 && r.json.duePaise === 0, r);
check('paid QR closed at Razorpay', qrs[G1].status === 'closed');
check('no tip row for an exact payment', sql(`select count(*) from public.captain_tips`) === '0');

// --- tip
r = await call(U.cashier, { ...BILL, bill_ref: 'ord_0002', invoice_no: 'A/26-27/0024', table: 'Table 5' });
const Q2 = r.json.id, G2 = Object.keys(qrs)[1];
pays(G2, 55000); due(Q2);
r = await call(U.cashier, { action: 'bill_qr_status', id: Q2 });
check('₹550 on ₹500: PAID with ₹50 tip', r.json.status === 'paid' && r.json.tipPaise === 5000, r);
check('₹50 tip credited to captain Ravi', sql(`select captain_name || ':' || tip_paise from public.captain_tips where bill_qr_id='${Q2}'`) === 'Ravi:5000');

// --- short payment, then the rest on the same QR
r = await call(U.captain, { ...BILL, bill_ref: 'ord_0003', invoice_no: 'A/26-27/0025', table: 'Table 6' });
const Q3 = r.json.id, G3 = Object.keys(qrs)[2];
pays(G3, 45000); due(Q3);
r = await call(U.captain, { action: 'bill_qr_status', id: Q3 });
check('₹450 on ₹500: PARTLY PAID, ₹50 still due', r.json.status === 'partly_paid' && r.json.paidPaise === 45000 && r.json.duePaise === 5000, r);
check('short-paid QR stays OPEN at Razorpay for the rest', qrs[G3].status === 'active');
const dup = qrs[G3].payments[0];
qrs[G3].payments.push({ ...dup }); due(Q3);
r = await call(U.captain, { action: 'bill_qr_status', id: Q3 });
check('same Razorpay payment seen twice: counted once', r.json.paidPaise === 45000 && sql(`select count(*) from public.bill_qr_payments where bill_qr_id='${Q3}'`) === '1', r);
pays(G3, 2000, 'failed'); due(Q3);
r = await call(U.captain, { action: 'bill_qr_status', id: Q3 });
check('a failed payment is not counted', r.json.paidPaise === 45000, r);
pays(G3, 5000); due(Q3);
r = await call(U.captain, { action: 'bill_qr_status', id: Q3 });
check('second scan pays ₹50: PAID (₹450 + ₹50), QR closed', r.json.status === 'paid' && r.json.paidPaise === 50000 && r.json.payments.length === 2 && qrs[G3].status === 'closed', r);

// --- monitor
r = await call(U.captain, { action: 'bill_qr_monitor', company_id: A });
check('captain monitor lists the bills and today\'s tips', r.status === 200 && r.json.qrs.length === 3 && r.json.tips.length === 1 && r.json.tips[0].tipPaise === 5000, r);
r = await call(U.ownerB, { action: 'bill_qr_monitor', company_id: A });
check('MUST REFUSE: another shop reads this monitor', r.status === 403, r);
r = await call(U.ownerB, { action: 'bill_qr_status', id: Q3 });
check('MUST REFUSE: another shop reads a bill QR', r.status === 404, r);
// monitor checks waiting QRs itself (no screen needs to tap anything)
r = await call(U.captain, { ...BILL, bill_ref: 'ord_0004', invoice_no: 'A/26-27/0026', table: 'Table 7' });
const Q4 = r.json.id, G4 = Object.keys(qrs)[3];
pays(G4, 20000); due(Q4);
r = await call(U.captain, { action: 'bill_qr_monitor', company_id: A });
const m4 = r.json.qrs.find((q: any) => q.id === Q4);
check('monitor picks up a short payment by itself: ₹200 paid, ₹300 due', m4 && m4.status === 'partly_paid' && m4.duePaise === 30000, m4);

// --- bill changed after printing (nothing paid yet) → new QR, old closed
r = await call(U.captain, { ...BILL, bill_ref: 'ord_0005', invoice_no: 'A/26-27/0027' });
const Q5 = r.json.id, G5 = Object.keys(qrs)[4];
r = await call(U.captain, { ...BILL, bill_ref: 'ord_0005', invoice_no: 'A/26-27/0027', amount_paise: 60000 });
check('bill changed before any payment: new QR for ₹600, old one closed', r.json.id !== Q5 && r.json.billPaise === 60000 && qrs[G5].status === 'closed'
  && sql(`select status from public.bill_qrs where id='${Q5}'`) === 'closed', r);
r = await call(U.captain, { ...BILL, bill_ref: 'ord_0004', amount_paise: 70000 });
check('MUST REFUSE: changing the amount of a bill that already has money on its QR', r.status === 400 && /already has/.test(r.json.error), r);

// --- close by hand
r = await call(U.captain, { action: 'bill_qr_close', id: Q4, reason: 'Paid the rest in cash' });
check('MUST REFUSE: captain closes a QR by hand', r.status === 403, r);
r = await call(U.manager, { action: 'bill_qr_close', id: Q4, reason: 'x' });
check('MUST REFUSE: close without a reason', r.status === 400, r);
r = await call(U.manager, { action: 'bill_qr_close', id: Q4, reason: 'Paid the rest in cash' });
check('manager closes a part-paid QR with a reason; paid money kept', r.status === 200 && r.json.status === 'closed' && r.json.paidPaise === 20000 && qrs[G4].status === 'closed', r);

// --- Razorpay account without QR Codes switched on
qrOff = true;
r = await call(U.captain, { ...BILL, bill_ref: 'ord_0006' });
check('QR Codes not enabled at Razorpay: says to ask Razorpay Support', r.status === 502 && /Razorpay Support/.test(r.json.error), r);
check('…and the half-made QR is marked failed (a new try is allowed)', sql(`select status from public.bill_qrs where bill_ref='ord_0006'`) === 'failed');
qrOff = false;
r = await call(U.captain, { ...BILL, bill_ref: 'ord_0006' });
check('new try works once enabled', r.status === 200 && r.json.status === 'open', r);

// --- direct database access
for (const [what, q] of [['read bill QRs', 'select * from public.bill_qrs'], ['read tips', 'select * from public.captain_tips'], ['credit a payment', `select public.bq_credit('${Q1}', 'pay_FAKE000001', 999999, 'upi', now())`]]) {
  let refused = false; try { sql(`set role authenticated; ${q};`); } catch { refused = true; }
  check('MUST REFUSE: signed-in user can ' + what + ' directly', refused);
}
console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

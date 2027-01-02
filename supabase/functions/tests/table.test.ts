// Tests the "table" Edge Function (table QR ordering, 0020) against the REAL local Postgres (people from 10_backend_tests.sql)
// with PhonePe's REAL guest code and a fake PhonePe that follows PhonePe's Standard Checkout v2 API.
// Run: node --experimental-strip-types functions/tests/table.test.ts   (PGHOST/PGPORT/PGUSER set)
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { handle, type Deps } from '../table/core.ts';
import * as PhonePe from '../phonepe/core.ts';

const A = 'aaaaaaaa-0000-0000-0000-000000000001', OWNER = '00000000-0000-0000-0000-0000000000a1';
function sql(q: string): string { return execFileSync('psql', ['-X', '-q', '-t', '-A', '-v', 'ON_ERROR_STOP=1', '-c', q], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim(); }
function lit(v: unknown): string {
  if (v === null || v === undefined) return 'null';
  if (typeof v === 'number') return String(v);
  if (typeof v === 'object') v = JSON.stringify(v);
  const tag = '$q' + Math.random().toString(36).slice(2, 8) + '$'; return tag + String(v) + tag;
}
const SETOF = new Set(['pp_creds_for', 'pay_get_server', 'pp_find', 'qr_keys_for']);
async function rpc(name: string, args: Record<string, unknown>) {
  const named = Object.entries(args).map(([k, v]) => k + ' => ' + lit(v) + (v !== null && typeof v === 'object' ? '::jsonb' : '')).join(', ');
  const q = SETOF.has(name) ? `set role service_role; select coalesce(jsonb_agg(to_jsonb(f)), '[]') from public.${name}(${named}) f;`
    : `set role service_role; select to_jsonb(public.${name}(${named}));`;
  try { return { data: JSON.parse(sql(q) || 'null'), error: null }; }
  catch (e: any) { const m = String(e.stderr || e.message).match(/ERROR:\s+(.*)/); return { data: null, error: { message: m ? m[1] : 'error' } }; }
}
const hex = (s: string) => createHash('sha256').update(s).digest('hex');
let pass = 0, fail = 0;
function check(name: string, ok: boolean, info: unknown = '') { if (ok) { pass++; console.log('PASS ' + name); } else { fail++; console.log('FAIL ' + name + '  ' + JSON.stringify(info)); } }

// ---------- fake PhonePe (UAT), same rules as phonepe.test.ts ----------
const GOOD = { id: 'TESTCLIENT_KIRO1', secret: 'test-' + 's'.repeat(15) };
let n = 0; const orders: Record<string, any> = {}; const payBodies: any[] = [];
const fakeHttp: PhonePe.Deps['http'] = async (method, url, headers, body) => {
  if (url === PhonePe.PHONEPE.test.auth) {
    const f = new URLSearchParams(body || '');
    if (f.get('client_id') !== GOOD.id || f.get('client_secret') !== GOOD.secret) return { status: 401, json: { code: 'UNAUTHORIZED' } };
    return { status: 200, json: { access_token: 'eyTOKEN' + String(++n).padStart(6, '0'), expires_at: Math.floor(Date.now() / 1000) + 3600 } };
  }
  const path = url.slice(PhonePe.PHONEPE.test.pg.length);
  if (method === 'POST' && path === '/checkout/v2/pay') {
    const b = JSON.parse(body || '{}'); payBodies.push(b);
    if (orders[b.merchantOrderId]) return { status: 417, json: { code: 'DUPLICATE_ORDER' } };
    const orderId = 'OMO' + String(++n).padStart(10, '0');
    orders[b.merchantOrderId] = { orderId, amount: b.amount, state: 'PENDING', payments: [] };
    return { status: 200, json: { orderId, state: 'PENDING', expireAt: Date.now() + 900000, redirectUrl: 'https://mercury-uat.phonepe.com/transact/uat_v2?token=tk' + n } };
  }
  const m = path.match(/^\/checkout\/v2\/order\/([^/]+)\/status$/);
  if (method === 'GET' && m) {
    const o = orders[decodeURIComponent(m[1])]; if (!o) return { status: 404, json: {} };
    return { status: 200, json: { orderId: o.orderId, state: o.state, amount: o.amount, paymentDetails: o.payments } };
  }
  return { status: 404, json: {} };
};
const ppDeps: PhonePe.Deps = { getUserId: async () => null, rpc, http: fakeHttp, sha256hex: async (s) => hex(s), now: () => Date.now(), functionUrl: 'https://x/functions/v1/phonepe', cronSecret: '' };
const created: any[] = [];
const deps: Deps = {
  rpc, sha256hex: async (s) => hex(s), siteUrl: 'https://www.kirobill.com',
  async createPay(provider, x) { created.push({ provider, ...x }); if (provider !== 'phonepe') throw new Error('only phonepe in this test'); return PhonePe.guestCreate(ppDeps, x.company, { id: x.paymentId, merchant_order_id: x.merchantOrderId! }, x.amount, x.label, x.returnUrl); },
  async refreshPay(provider, id) { if (provider === 'phonepe') await PhonePe.guestRefresh(ppDeps, id); },
};
async function call(body: unknown, method = 'POST') {
  const r = await handle(new Request('https://x/functions/v1/table', { method, headers: { 'Content-Type': 'application/json' }, body: method === 'POST' ? (typeof body === 'string' ? body : JSON.stringify(body)) : undefined }), deps);
  return { status: r.status, json: method === 'OPTIONS' ? null : await r.json() };
}
function publish(mode: string, menu: any, enabled = true) {
  const claims = JSON.stringify({ sub: OWNER, role: 'authenticated' });
  return JSON.parse(sql(`select set_config('request.jwt.claims', ${lit(claims)}, false); set role authenticated; select public.qr_publish('${A}', ${enabled}, '${mode}', ${lit(menu)}::jsonb, '[{"tableId":"t1","name":"T1","area":"Hall"},{"tableId":"t2","name":"T2","area":"Hall"}]'::jsonb);`).split('\n').pop()!);
}
const GST5 = [{ code: 'CGST', bp: 250 }, { code: 'SGST', bp: 250 }];
const MENU = { cats: [{ id: 'c1', name: 'Dosa' }], ctx: { regime: 'regular', pricesIncludeTax: false, roundToRupee: true },
  items: [{ id: 'i1', catId: 'c1', name: 'Masala Dosa', pricePaise: 12000, foodType: 'veg', tax: GST5, taxRateId: 'gst5', taxRateName: 'GST 5%', variants: [] },
          { id: 'i2', catId: 'c1', name: 'Coffee', pricePaise: 4000, tax: GST5, variants: [{ name: 'Small', pricePaise: 4000 }, { name: 'Large', pricePaise: 6000 }] },
          { id: 'i3', catId: 'c1', name: 'Rava Dosa', pricePaise: 13000, tax: GST5, variants: [], soldOut: true },
          { id: 'i4', catId: 'c1', name: 'Odd price', pricePaise: 12345, tax: GST5, variants: [] }] };
const KEY = 'k'.repeat(30), KEY2 = 'z'.repeat(30);

// ---------- engine copy matches the app ----------
const APP = process.env.KIRO_POS_HTML || '/home/claude/kiro-pos/source/src/html/20-body-and-small-scripts.html';
if (existsSync(APP)) {
  const html = readFileSync(APP, 'utf8'), mine = readFileSync(new URL('../table/engine.ts', import.meta.url), 'utf8');
  const s = html.indexOf('/*\n * KIRO billing engine.'), e = html.indexOf('    valid: valid\n  };\n});', s) + '    valid: valid\n  };\n});'.length;
  check('server bill engine is an exact copy of the app\'s', s > 0 && mine.includes(html.slice(s, e)));
} else console.log('SKIP engine copy check (app repository not next to this one)');

// ---------- staff mode ----------
const tables = publish('staff', MENU).tables, T1 = tables.find((t: any) => t.tableId === 't1').token;
let r = await call({ action: 'menu', token: 'ABCDEFGHJKLMNPQRSTUV' });
check('unknown QR: plain message, 404', r.status === 404 && /not valid/.test(r.json.error), r);
r = await call({ action: 'menu', token: T1 });
check('menu: shop, table, 4 dishes, sold-out marked', r.status === 200 && r.json.shop === 'Shop A' && r.json.table === 'T1' && r.json.items.length === 4 && r.json.items[2].soldOut === true, r);
check('menu does not send tax setup or ids of other tables', !JSON.stringify(r.json).includes('CGST') && !JSON.stringify(r.json).includes(T1), r.json);
check('staff mode: no online payment offered', r.json.mode === 'staff' && r.json.payOnline === false);
r = await call({ action: 'quote', token: T1, lines: [{ id: 'i1', qty: 2, pricePaise: 1 }] });
check('quote: 2 Masala Dosa = ₹240 + ₹12 GST = ₹252 (price from phone ignored)', r.json.subtotal === 24000 && r.json.tax === 1200 && r.json.total === 25200, r);
r = await call({ action: 'quote', token: T1, lines: [{ id: 'i4', qty: 1 }] });
check('quote: ₹123.45 + ₹6.18 GST = ₹129.63, rounded to ₹130 like the app', r.json.total === 13000 && r.json.tax === 618 && r.json.roundOff === 37, r);
for (const [label, lines, want] of [
  ['sold-out dish refused', [{ id: 'i3', qty: 1 }], /sold out/],
  ['unknown dish refused', [{ id: 'nope', qty: 1 }], /no longer on the menu/],
  ['size needed for Coffee', [{ id: 'i2', qty: 1 }], /Choose a size/],
  ['made-up size refused', [{ id: 'i2', qty: 1, variant: 'Huge' }], /Choose a size/],
  ['quantity 0 refused', [{ id: 'i1', qty: 0 }], /between 1 and 50/],
  ['quantity 51 refused', [{ id: 'i1', qty: 51 }], /between 1 and 50/],
  ['half quantity refused', [{ id: 'i1', qty: 1.5 }], /between 1 and 50/],
  ['empty order refused', [], /empty/],
  ['51 lines refused', Array.from({ length: 51 }, () => ({ id: 'i1', qty: 1 })), /Too many/],
] as const) {
  r = await call({ action: 'order', token: T1, lines, key: KEY, idem: 'idem-' + Math.random().toString(36).slice(2, 10) });
  check('order: ' + label, r.status >= 400 && want.test(r.json.error), r);
}
r = await call({ action: 'order', token: T1, lines: [{ id: 'i1', qty: 1 }], key: 'short', idem: 'idem-aaaa1' });
check('order: weak customer key refused', r.status === 400, r);
r = await call({ action: 'order', token: T1, lines: [{ id: 'i1', qty: 2, note: 'less oil' }, { id: 'i2', qty: 1, variant: 'Large' }], note: 'Birthday', key: KEY, idem: 'idem-staff-01' });
check('staff mode: order placed, total ₹252 + ₹63 = ₹315', r.status === 200 && r.json.status === 'placed' && r.json.total_paise === 31500 && !r.json.pay, r);
const O1 = r.json.id;
const row = JSON.parse(sql(`select to_jsonb(g) from public.guest_orders g where id='${O1}'`));
check('server saved its own prices and tax, not the phone\'s', row.lines[0].unitPricePaise === 12000 && row.lines[1].unitPricePaise === 6000 && row.lines[1].variant === 'Large'
  && row.lines[0].taxRateId === 'gst5' && row.lines[0].taxComponents.length === 2 && row.lines[0].note === 'less oil' && row.note === 'Birthday', row);
check('only a hash of the customer key is stored', row.key_hash === hex(KEY) && !JSON.stringify(row).includes(KEY));
r = await call({ action: 'order', token: T1, lines: [{ id: 'i1', qty: 2 }], key: KEY, idem: 'idem-staff-01' });
check('same send twice (weak network): one order', r.json.id === O1);
r = await call({ action: 'status', id: O1, key: KEY });
check('customer status: placed, with lines', r.json.status === 'placed' && r.json.lines.length === 2 && r.json.table === 'T1', r);
r = await call({ action: 'status', id: O1, key: KEY2 });
check('MUST REFUSE: someone else\'s key sees nothing', r.status === 404, r);

// ---------- inclusive prices ----------
publish('staff', { ...MENU, ctx: { regime: 'regular', pricesIncludeTax: true, roundToRupee: true } });
r = await call({ action: 'quote', token: T1, lines: [{ id: 'i1', qty: 2 }] });
check('prices include GST: total is the menu price (₹240)', r.json.total === 24000 && r.json.tax > 0, r);
publish('staff', { ...MENU, ctx: { regime: 'none', pricesIncludeTax: false, roundToRupee: false } });
r = await call({ action: 'quote', token: T1, lines: [{ id: 'i1', qty: 2 }] });
check('shop without GST: no tax added', r.json.total === 24000 && r.json.tax === 0, r);

// ---------- turned off ----------
publish('staff', MENU, false);
r = await call({ action: 'menu', token: T1 });
check('turned off: customer sees "not taking orders by QR"', r.status === 409 && /not taking orders/.test(r.json.error) && r.json.shop === 'Shop A', r);

// ---------- pay first (Direct KOT) ----------
sql(`delete from public.phonepe_tokens; delete from public.shop_payment_accounts where company_id='${A}';`);
sql(`set role service_role; select public.pp_save_account('${A}', '${OWNER}', '${GOOD.id}', 1, '${GOOD.secret}', 'test', '${'ab'.repeat(32)}');`);
publish('pay_first', MENU);
r = await call({ action: 'menu', token: T1 });
check('pay first: menu says pay online', r.json.mode === 'pay_first' && r.json.payOnline === true && r.json.provider === 'phonepe', r);
r = await call({ action: 'order', token: T1, lines: [{ id: 'i1', qty: 2 }], key: KEY, idem: 'idem-pay-0001' });
check('pay first: order waits for payment, PhonePe page given', r.status === 200 && r.json.status === 'awaiting_payment' && /^https:\/\/mercury-uat\.phonepe\.com\//.test(r.json.pay && r.json.pay.url), r);
const O2 = r.json.id;
const body = payBodies[payBodies.length - 1];
check('PhonePe asked for exactly ₹252, back to this order\'s page', body.amount === 25200 && body.paymentFlow.merchantUrls.redirectUrl === 'https://www.kirobill.com/t/#o=' + O2, body);
const payRow = JSON.parse(sql(`select to_jsonb(p) from public.online_payments p where guest_order_id='${O2}'`));
check('payment is on the shop\'s PhonePe, for the guest order, no staff member', payRow.provider === 'phonepe' && payRow.created_by === null && payRow.status === 'created', payRow);
r = await call({ action: 'status', id: O2, key: KEY });
check('before paying: still waiting, pay link offered again', r.json.status === 'awaiting_payment' && r.json.pay && r.json.pay.url, r);
r = await call({ action: 'order', token: T1, lines: [{ id: 'i1', qty: 2 }], key: KEY, idem: 'idem-pay-0001' });
check('same send twice: same order, same payment (no second charge)', r.json.id === O2 && sql(`select count(*) from public.online_payments where guest_order_id='${O2}'`) === '1', r);
// customer pays on PhonePe
const o = orders[payRow.merchant_order_id]; o.state = 'COMPLETED'; o.payments = [{ paymentMode: 'UPI_INTENT', transactionId: 'OM' + '1'.repeat(12), amount: 25200, state: 'COMPLETED' }];
sql(`update public.online_payments set next_check_at = now() - interval '1 second' where id='${payRow.id}'`);
r = await call({ action: 'status', id: O2, key: KEY });
check('after paying: server checks PhonePe and the order is PAID', r.json.status === 'paid' && !r.json.pay, r);
check('paid order now waits in the shop\'s inbox for the KOT', sql(`select status from public.guest_orders where id='${O2}'`) === 'paid');
r = await call({ action: 'pay', id: O2, key: KEY });
check('paying again after paid: no new payment', r.json.status === 'paid' && sql(`select count(*) from public.online_payments where guest_order_id='${O2}'`) === '1', r);
// a payment that fails, then a new try
r = await call({ action: 'order', token: T1, lines: [{ id: 'i2', qty: 1, variant: 'Small' }], key: KEY2, idem: 'idem-pay-0002' });
const O3 = r.json.id, p3 = JSON.parse(sql(`select to_jsonb(p) from public.online_payments p where guest_order_id='${O3}'`));
orders[p3.merchant_order_id].state = 'FAILED'; orders[p3.merchant_order_id].errorCode = 'TXN_FAILED';
sql(`update public.online_payments set next_check_at = now() - interval '1 second' where id='${p3.id}'`);
r = await call({ action: 'status', id: O3, key: KEY2 });
check('failed payment: order still unpaid, customer told to try again', r.json.status === 'awaiting_payment' && r.json.payFailed === true && !r.json.pay, r);
r = await call({ action: 'pay', id: O3, key: KEY2 });
check('try again: a new PhonePe payment page', r.json.status === 'awaiting_payment' && r.json.pay && /phonepe/.test(r.json.pay.url) && sql(`select count(*) from public.online_payments where guest_order_id='${O3}'`) === '2', r);
// a different amount is never accepted
r = await call({ action: 'order', token: T1, lines: [{ id: 'i1', qty: 1 }], key: KEY2, idem: 'idem-pay-0003' });
const O4 = r.json.id, p4 = JSON.parse(sql(`select to_jsonb(p) from public.online_payments p where guest_order_id='${O4}'`));
orders[p4.merchant_order_id].state = 'COMPLETED'; orders[p4.merchant_order_id].payments = [{ paymentMode: 'UPI_QR', transactionId: 'OM' + '2'.repeat(12), amount: 100, state: 'COMPLETED' }];
sql(`update public.online_payments set next_check_at = now() - interval '1 second' where id='${p4.id}'`);
r = await call({ action: 'status', id: O4, key: KEY2 });
check('MUST REFUSE: PhonePe shows a different amount → order NOT paid', r.json.status === 'awaiting_payment' && sql(`select status from public.guest_orders where id='${O4}'`) === 'awaiting_payment', r);

// ---------- Stage 2 (1 Jan 2027, 0035): call a waiter, ask for the bill, ask for water ----------
// The shop's waiter from test 10 (Sita); the kitchen and other roles are checked in A8_table_calls_tests.sql.
const WAITER = sql(`select user_id from public.staff where company_id='${A}' and role='waiter' and active limit 1`);
const WNAME = sql(`select name from public.staff where user_id='${WAITER}' and company_id='${A}'`);
function asUser(u: string, q: string): any {
  try { return JSON.parse(sql(`select set_config('request.jwt.claims', ${lit(JSON.stringify({ sub: u, role: 'authenticated' }))}, false); set role authenticated; select to_jsonb(${q});`).split('\n').pop() || 'null'); }
  catch (e: any) { const m = String(e.stderr || e.message).match(/ERROR:\s+(.*)/); return { error: m ? m[1] : 'error' }; }
}
publish('staff', MENU);
const KEY3 = 'c'.repeat(30), KEY4 = 'd'.repeat(30);
r = await call({ action: 'call', token: T1, kind: 'waiter', key: KEY3 });
const C1 = r.json.id;
check('guest calls a waiter: the call is open', r.status === 200 && r.json.status === 'open' && r.json.kind === 'waiter' && !r.json.again, r);
r = await call({ action: 'call', token: T1, kind: 'waiter', key: KEY4 });
check('a second phone at the same table calling again: the same call, no second ring', r.json.id === C1 && r.json.again === true, r);
r = await call({ action: 'call', token: T1, kind: 'bill', key: KEY3 });
const C2 = r.json.id;
check('asking for the bill is its own call', r.status === 200 && r.json.kind === 'bill' && C2 !== C1, r);
r = await call({ action: 'call', token: T1, kind: 'dance', key: KEY3 });
check('MUST REFUSE: an unknown kind of call', r.status === 400, r);
r = await call({ action: 'call', token: 'X'.repeat(20), kind: 'waiter', key: KEY3 });
check('MUST REFUSE: a table QR that does not exist', r.status === 404, r);
r = await call({ action: 'call', token: T1, kind: 'waiter', key: 'short' });
check('MUST REFUSE: a call without a proper phone key', r.status === 400, r);
let list = asUser(WAITER, `public.qr_calls('${A}')`);
check('the waiter sees both calls with the table name', Array.isArray(list) && list.length === 2 && list.every((x: any) => x.tableName === 'T1'), list);
r = await call({ action: 'call_status', id: C1, key: KEY3 });
check('guest: "Waiter called" (open, no name yet)', r.json.status === 'open' && r.json.name === null, r);
r = await call({ action: 'call_status', id: C1, key: KEY4 });
check('MUST REFUSE: another phone cannot read this call', r.status === 404, r);
let a = asUser(WAITER, `public.qr_call_ack('${C1}')`);
check('the waiter taps "I\'m going"', a.ok === true && a.status === 'coming' && a.ackName === WNAME, a);
a = asUser(OWNER, `public.qr_call_ack('${C1}')`);
check('a second device tapping "I\'m going" is told who is already going', a.ok === false && a.status === 'coming' && a.ackName === WNAME, a);
r = await call({ action: 'call_status', id: C1, key: KEY3 });
check('guest sees the first name only: "' + WNAME.split(' ')[0] + ' is coming"', r.json.status === 'coming' && r.json.name === WNAME.split(' ')[0], r);
a = asUser(WAITER, `public.qr_call_done('${C1}')`);
check('Done closes the call', a.ok === true && a.status === 'done', a);
a = asUser(OWNER, `public.qr_call_done('${C2}')`);
check('Done also works on a call nobody took yet (already at the table)', a.ok === true && sql(`select ack_name from public.guest_calls where id='${C2}'`) !== '', a);
list = asUser(WAITER, `public.qr_calls('${A}')`);
check('closed calls leave the list', Array.isArray(list) && list.length === 0, list);
r = await call({ action: 'call', token: T1, kind: 'waiter', key: KEY3 });
check('after Done, the table can call again (a new call)', r.status === 200 && r.json.id !== C1 && !r.json.again, r);
const C5 = r.json.id;
sql(`update public.guest_calls set created_at = now() - interval '21 minutes' where id='${C5}'`);
r = await call({ action: 'call_status', id: C5, key: KEY3 });
check('a call nobody answered in 20 minutes expires', r.json.status === 'expired', r);
// 0036: Call the manager; water and bill choices. The waiter never sees or answers a manager call.
sql(`delete from public.guest_calls where company_id='${A}'`);
r = await call({ action: 'call', token: T1, kind: 'manager', key: KEY3 });
const CM = r.json.id;
check('0036: guest calls the manager', r.status === 200 && r.json.kind === 'manager' && r.json.status === 'open', r);
r = await call({ action: 'call', token: T1, kind: 'water', key: KEY3, detail: 'bottle' });
check('0036: water, bottled', r.status === 200 && r.json.detail === 'bottle', r);
r = await call({ action: 'call', token: T1, kind: 'bill', key: KEY3, detail: 'card' });
const CB = r.json.id;
check('0036: the bill, paying by card', r.status === 200 && r.json.detail === 'card', r);
r = await call({ action: 'call', token: T1, kind: 'water', key: KEY3, detail: 'card' });
check('0036 MUST REFUSE: a bill choice on water', r.status === 400, r);
r = await call({ action: 'call', token: T1, kind: 'bill', key: KEY3, detail: 'bitcoin' });
check('0036 MUST REFUSE: a made-up choice', r.status === 400, r);
r = await call({ action: 'call_status', id: CB, key: KEY3 });
check('0036: guest status carries the choice', r.json.detail === 'card', r);
list = asUser(WAITER, `public.qr_calls('${A}')`);
check('0036: the waiter sees water and bill with choices, not the manager call', Array.isArray(list) && list.length === 2 && !list.some((x: any) => x.kind === 'manager') && list.some((x: any) => x.kind === 'water' && x.detail === 'bottle'), list);
a = asUser(WAITER, `public.qr_call_ack('${CM}')`);
check('0036 MUST REFUSE: the waiter cannot take the manager call', String(a.error || '').includes('not_allowed'), a);
list = asUser(OWNER, `public.qr_calls('${A}')`);
check('0036: the owner sees the manager call', Array.isArray(list) && list.some((x: any) => x.kind === 'manager'), list);
a = asUser(OWNER, `public.qr_call_ack('${CM}')`);
check('0036: the owner takes the manager call', a.ok === true, a);
r = await call({ action: 'call_status', id: CM, key: KEY3 });
check('0036: guest sees who is coming', r.json.status === 'coming' && !!r.json.name, r);
sql(`delete from public.guest_calls where company_id='${A}'`);
for (const k of ['waiter', 'bill', 'water']) { await call({ action: 'call', token: T1, kind: k, key: KEY3 }); }
sql(`update public.guest_calls set status = 'done' where company_id='${A}'`);
for (const k of ['waiter', 'bill', 'water']) { await call({ action: 'call', token: T1, kind: k, key: KEY3 }); }
sql(`update public.guest_calls set status = 'done' where company_id='${A}'`);
r = await call({ action: 'call', token: T1, kind: 'waiter', key: KEY3 });
check('MUST REFUSE: more than 6 calls from one table in 10 minutes', r.status === 429 && /several times/.test(r.json.error), r);
publish('staff', MENU, false);
r = await call({ action: 'call', token: T1, kind: 'water', key: KEY3 });
check('MUST REFUSE: calls when the shop has QR switched off', r.status === 409, r);
check('MUST REFUSE: nobody reads the calls table directly', String((asUser(WAITER, `(select count(*) from public.guest_calls)`) || {}).error || '').includes('permission denied'));

// ---------- 0039: secure table sessions (the phone check) ----------
sql(`update public.qr_shops set enabled = true, check_phones = false where company_id='${A}'`);
r = await call({ action: 'menu', token: T1 });
check('0039: the menu says whether phones are checked (off)', r.status === 200 && r.json.checkPhones === false, r);
r = await call({ action: 'join', token: T1, device: 'e'.repeat(30), label: 'iPhone' });
check('0039: with the check off, join says no check is needed', r.status === 200 && r.json.check === false, r);
sql(`update public.qr_shops set check_phones = true where company_id='${A}'`);
sql(`update public.guest_orders set created_at = created_at - interval '1 hour' where company_id='${A}'`);
r = await call({ action: 'menu', token: T1 });
check('0039: the menu says phones are checked (on)', r.json.checkPhones === true, r);
const DEV1 = 'p'.repeat(32), DEV2 = 'q'.repeat(32);
r = await call({ action: 'order', token: T1, lines: [{ id: 'i1', qty: 1 }], key: KEY, idem: 'idem-sess-0001' });
check('0039 MUST REFUSE: an order with only the QR (no allowed phone)', r.status === 409 && /not open for ordering/.test(r.json.error), r);
r = await call({ action: 'join', token: T1, device: DEV1, label: 'iPhone <b>' });
check('0039: Start ordering: the table is requested and the phone waits', r.status === 200 && r.json.check === true && r.json.session === 'requested' && r.json.device === 'waiting', r);
r = await call({ action: 'join', token: T1, device: 'short' });
check('0039 MUST REFUSE: a bad phone secret', r.status === 400, r);
r = await call({ action: 'join_status', token: T1, device: DEV1 });
check('0039: the phone sees it is waiting', r.json.device === 'waiting', r);
let ses = asUser(WAITER, `public.qr_sessions('${A}')`);
const D1 = ses && ses.sessions && ses.sessions[0] && ses.sessions[0].devices[0] && ses.sessions[0].devices[0].id;
check('0039: the captain sees the waiting phone, its name cleaned', !!D1 && ses.sessions[0].devices[0].label === 'iPhone b', ses);
let dec = asUser(WAITER, `public.qr_device_decide('${D1}', true)`);
check('0039: the captain allows it: the table opens', dec && dec.status === 'allowed', dec);
r = await call({ action: 'join_status', token: T1, device: DEV1 });
check('0039: the phone sees it is allowed, and by whom', r.json.device === 'allowed' && r.json.session === 'open' && !!r.json.by, r);
r = await call({ action: 'order', token: T1, lines: [{ id: 'i1', qty: 1 }], key: KEY, device: DEV1, idem: 'idem-sess-0002' });
check('0039: the allowed phone orders', r.status === 200 && !!r.json.id, r);
r = await call({ action: 'order', token: T1, lines: [{ id: 'i1', qty: 1 }], key: KEY, device: DEV2, idem: 'idem-sess-0003' });
check('0039 MUST REFUSE: another phone that was never allowed', r.status === 403 && /not allowed this phone/.test(r.json.error), r);
r = await call({ action: 'order', token: T1, lines: [{ id: 'i1', qty: 1 }], key: KEY, device: DEV1, idem: 'idem-sess-0002' });
check('0039: the same order sent twice comes back once', r.status === 200 && sql(`select count(*) from public.guest_orders where idem='idem-sess-0002'`) === '1', r);
const SID = sql(`select id from public.table_sessions where company_id='${A}' and status='open' limit 1`);
dec = asUser(WAITER, `public.qr_session_close('${SID}', 'paid')`);
check('0039: staff close the table after payment', dec && dec.ok === true, dec);
r = await call({ action: 'order', token: T1, lines: [{ id: 'i1', qty: 1 }], key: KEY, device: DEV1, idem: 'idem-sess-0004' });
check('0039 MUST REFUSE: the old phone secret after the table is closed', r.status === 409, r);
r = await call({ action: 'join_status', token: T1, device: DEV1 });
check('0039: the phone sees the table is closed', r.json.session === 'closed', r);
sql(`update public.qr_shops set check_phones = false where company_id='${A}'`);

// ---------- 0040: guest details and OTP ----------
sql(`update public.qr_shops set enabled = true, check_phones = false, ask_guest = false, guest_otp = false where company_id='${A}'`);
sql(`update public.guest_orders set created_at = created_at - interval '2 hours' where company_id='${A}'`);
const GD1 = 'g'.repeat(32), GD2 = 'h'.repeat(32), GD3 = 'j'.repeat(32);
r = await call({ action: 'menu', token: T1 });
check('0040: the menu says guest details are off by default', r.json.askGuest === false && r.json.guestOtp === false, r);
sql(`update public.qr_shops set ask_guest = true where company_id='${A}'`);
r = await call({ action: 'menu', token: T1 });
check('0040: the menu says the page must ask for details', r.json.askGuest === true && r.json.guestOtp === false, r);
r = await call({ action: 'order', token: T1, lines: [{ id: 'i1', qty: 1 }], key: KEY, device: GD1, idem: 'idem-guest-0001' });
check('0040 MUST REFUSE: an order before name and mobile', r.status === 403 && /name and mobile/.test(r.json.error), r);
r = await call({ action: 'guest_give', token: T1, device: GD1, name: 'Asha', phone: '12345', consent: true });
check('0040: a wrong mobile gets plain words', r.status === 400 && /10-digit/.test(r.json.error), r);
r = await call({ action: 'guest_give', token: T1, device: GD1, name: 'Asha', phone: '9876512345', consent: false });
check('0040: consent is required', r.status === 400 && /tick the box/.test(r.json.error), r);
r = await call({ action: 'guest_give', token: T1, device: GD1, name: 'Asha', phone: '98765 12345', birthday: { month: 4, day: 31 }, consent: true });
check('0040: 31 April is refused', r.status === 400 && /real birthday/.test(r.json.error), r);
r = await call({ action: 'guest_give', token: T1, device: GD1, name: 'Asha', phone: '98765 12345', birthday: { month: 4, day: 14 }, consent: true });
check('0040: details given (no OTP): done', r.status === 200 && r.json.done === true && r.json.status === 'given', r);
r = await call({ action: 'guest_state', token: T1, device: GD1 });
check('0040: the page sees the details are done, with the name and last 4 digits only', r.json.done === true && r.json.name === 'Asha' && r.json.phoneEnd === '2345' && !('phone' in r.json), r);
r = await call({ action: 'order', token: T1, lines: [{ id: 'i1', qty: 1 }], key: KEY, device: GD1, idem: 'idem-guest-0002' });
check('0040: after details the order goes through with the guest on it', r.status === 200 && sql(`select guest_id is not null from public.guest_orders where idem='idem-guest-0002'`) === 't', r);
// OTP in test mode (no SMS set up)
sql(`update public.qr_shops set guest_otp = true where company_id='${A}'`);
r = await call({ action: 'guest_give', token: T1, device: GD2, name: 'Bala', phone: '9876522222', consent: true });
check('0040: OTP on, no SMS set up: test mode, the code is NOT sent back to the phone', r.status === 200 && r.json.status === 'code_sent' && r.json.test === true && !('code' in r.json) && !JSON.stringify(r.json).match(/\d{6}/), r);
const code2 = sql(`select test_code from public.qr_guest_links where key_hash='${hex(GD2)}'`);
const staffCodes = asUser(WAITER, `public.qr_guest_codes('${A}')`);
check('0040: the waiter sees the test code to read out', !!staffCodes && staffCodes.codes.some((c: any) => c.code === code2 && c.name === 'Bala'), staffCodes);
r = await call({ action: 'guest_give', token: T1, device: GD2, name: 'Bala', phone: '9876522222', consent: true });
check('0040: asking again at once says wait, with seconds', r.status === 429 && r.json.wait > 0, r);
r = await call({ action: 'guest_verify', token: T1, device: GD2, code: code2 === '123456' ? '654321' : '123456' });
check('0040: a wrong code says tries left', r.status === 400 && r.json.left === 4, r);
r = await call({ action: 'guest_verify', token: T1, device: GD2, code: 'abc' });
check('0040: a code that is not 6 digits is refused without using a try', r.status === 400 && sql(`select code_tries from public.qr_guest_links where key_hash='${hex(GD2)}'`) === '1', r);
r = await call({ action: 'guest_verify', token: T1, device: GD1, code: code2 });
check('0040 MUST REFUSE: another phone cannot use this code', r.status !== 200, r);
r = await call({ action: 'guest_verify', token: T1, device: GD2, code: code2 });
check('0040: the right code checks the number', r.status === 200 && r.json.done === true, r);
r = await call({ action: 'order', token: T1, lines: [{ id: 'i1', qty: 1 }], key: KEY, device: GD2, idem: 'idem-guest-0003' });
check('0040: the checked phone orders', r.status === 200, r);
// Real SMS set up (stand-in sender)
const sms: any[] = [];
const smsDeps: Deps = { ...deps, smsReady: true, async sendSms(p, c, shop) { sms.push({ p, c, shop }); return true; } };
const callSms = async (body: any) => { const res = await handle(new Request('https://x/', { method: 'POST', body: JSON.stringify(body) }), smsDeps); return { status: res.status, json: await res.json() }; };
r = await callSms({ action: 'guest_give', token: T1, device: GD3, name: 'Chitra', phone: '+91 98765 33333', consent: true });
check('0040: with SMS set up the code is sent to the 10-digit number, not in test mode', r.status === 200 && r.json.test === false && sms.length === 1 && sms[0].p === '9876533333' && /^\d{6}$/.test(sms[0].c), { r, sms });
check('0040: with real SMS the code is never kept for staff', sql(`select test_code is null from public.qr_guest_links where key_hash='${hex(GD3)}'`) === 't');
r = await callSms({ action: 'guest_verify', token: T1, device: GD3, code: sms[0].c });
check('0040: the code from the SMS works', r.status === 200 && r.json.done === true, r);
const failDeps: Deps = { ...deps, smsReady: true, async sendSms() { return false; } };
const r9 = await handle(new Request('https://x/', { method: 'POST', body: JSON.stringify({ action: 'guest_give', token: T1, device: 'k'.repeat(32), name: 'Dev', phone: '9876544444', consent: true }) }), failDeps);
const j9: any = await r9.json();
check('0040: if the SMS fails the guest is told in plain words', r9.status === 502 && /could not be sent/.test(j9.error), j9);
sql(`update public.qr_shops set ask_guest = false, guest_otp = false where company_id='${A}'`);

// ---------- request checks ----------
r = await call('{not json'); check('broken request → 400', r.status === 400);
r = await call({ action: 'menu', token: T1, pad: 'x'.repeat(20000) }); check('huge request → 413', r.status === 413);
r = await call(null, 'GET'); check('GET → 405', r.status === 405);
r = await call({ action: 'nope' }); check('unknown action → 400', r.status === 400);
const opt = await handle(new Request('https://x/', { method: 'OPTIONS' }), deps); check('OPTIONS → CORS', opt.headers.get('Access-Control-Allow-Origin') === '*');

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

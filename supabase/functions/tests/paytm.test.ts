// Tests the Paytm Edge Function against the REAL local Postgres (migrations up to 0017, people from 10_backend_tests.sql)
// and a fake Paytm that signs its answers with Paytm's OFFICIAL checksum library (tests/vendor/PaytmChecksum.cjs).
// Run: node --experimental-strip-types functions/tests/paytm.test.ts   (PGHOST/PGPORT/PGUSER set)
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { handle, paytmSign, paytmVerify, paytmParamString, rawBody, PAYTM, type Deps } from '../paytm/core.ts';
const PaytmChecksum = createRequire(import.meta.url)('./vendor/PaytmChecksum.cjs');

const A = 'aaaaaaaa-0000-0000-0000-000000000001';
const U = { owner: '00000000-0000-0000-0000-0000000000a1', manager: '00000000-0000-0000-0000-0000000000a2', cashier: '00000000-0000-0000-0000-0000000000a3',
  captain: '00000000-0000-0000-0000-0000000000a4', ownerB: '00000000-0000-0000-0000-0000000000b1' };
const SETOF = new Set(['pay_get', 'pt_creds_for', 'pt_find', 'pp_due', 'pay_get_server']);
function sql(q: string): string { return execFileSync('psql', ['-X', '-q', '-t', '-A', '-v', 'ON_ERROR_STOP=1', '-c', q], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim(); }
function lit(v: unknown): string {
  if (v === null || v === undefined) return 'null';
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  const tag = '$q' + Math.random().toString(36).slice(2, 8) + '$'; return tag + String(v) + tag;
}
async function realRpc(name: string, args: Record<string, unknown>) {
  const named = Object.entries(args).map(([k, v]) => k + ' => ' + lit(v)).join(', ');
  const q = SETOF.has(name) ? `set role service_role; select coalesce(jsonb_agg(to_jsonb(f)), '[]') from public.${name}(${named}) f;` : `set role service_role; select to_jsonb(public.${name}(${named}));`;
  try { return { data: JSON.parse(sql(q) || 'null'), error: null }; }
  catch (e: any) { const m = String(e.stderr || e.message).match(/ERROR:\s+(.*)/); return { data: null, error: { message: m ? m[1] : 'error' } }; }
}
let pass = 0, fail = 0;
function check(name: string, ok: boolean, info: unknown = '') { if (ok) { pass++; console.log('PASS ' + name); } else { fail++; console.log('FAIL ' + name + '  ' + JSON.stringify(info)); } }

// Made-up test values, built at run time (not secrets).
const MIDV = 'KIROTEST' + '12345678', KEY = 'k'.repeat(8) + 'K'.repeat(8);

// ---------- 1. checksum: KIRO's Web Crypto version and Paytm's official library agree both ways ----------
const body1 = JSON.stringify({ mid: MIDV, orderId: 'KIRO' + 'a'.repeat(32), amount: '368.00' });
check('KIRO signature is accepted by Paytm\'s official library', await PaytmChecksum.verifySignature(body1, KEY, await paytmSign(body1, KEY)));
check('Paytm\'s official signature is accepted by KIRO', await paytmVerify(body1, KEY, await PaytmChecksum.generateSignature(body1, KEY)));
const form = { MID: MIDV, ORDERID: 'KIRO' + 'b'.repeat(32), TXNAMOUNT: '10.00', STATUS: 'TXN_SUCCESS', TXNID: '2026122411', PAYMENTMODE: 'UPI' };
const offSig = await PaytmChecksum.generateSignature({ ...form }, KEY);
check('form webhook: official signature verified by KIRO (sorted values joined with |)', await paytmVerify(paytmParamString({ ...form, CHECKSUMHASH: offSig }), KEY, offSig));
check('MUST REFUSE: changed amount fails the checksum', !(await paytmVerify(paytmParamString({ ...form, TXNAMOUNT: '1.00' }), KEY, offSig)));
check('MUST REFUSE: wrong merchant key fails', !(await paytmVerify(body1, 'x'.repeat(16), await paytmSign(body1, KEY))));
check('MUST REFUSE: garbage checksum fails without crashing', !(await paytmVerify(body1, KEY, 'not-base64!!')));
check('raw body is cut out exactly, braces inside strings included', rawBody('{"head":{"signature":"x"},"body":{"a":"}{","b":{"c":1}}}') === '{"a":"}{","b":{"c":1}}');

// ---------- 2. fake Paytm (staging), signing like the real one ----------
type Order = { orderId: string; amount: string; status: string; txnId?: string; mode?: string; qrId: string };
let orders: Record<string, Order> = {}; let calls: { path: string; body: any }[] = []; let down = false, n = 0, badSig = false, qrAmountLie = false;
async function signedReply(body: any) {
  const bt = JSON.stringify(body);
  const sig = badSig ? await PaytmChecksum.generateSignature(bt, 'z'.repeat(16)) : await PaytmChecksum.generateSignature(bt, KEY);
  return { status: 200, text: '{"head":{"responseTimestamp":"1","version":"v1","signature":"' + sig + '"},"body":' + bt + '}' };
}
const fakeHttp: Deps['http'] = async (url, text) => {
  if (down) throw new Error('network');
  if (!url.startsWith(PAYTM.test)) return { status: 404, text: '' };
  const path = url.slice(PAYTM.test.length), j = JSON.parse(text), raw = rawBody(text)!;
  calls.push({ path, body: j.body });
  if (j.body.mid !== MIDV || !(await PaytmChecksum.verifySignature(raw, KEY, j.head.signature)))
    return signedReply({ resultInfo: { resultStatus: 'F', resultCode: '2005', resultMsg: 'Checksum provided is invalid' } }).then((r) => (j.body.mid === MIDV ? r : { status: 200, text: '{"head":{},"body":{"resultInfo":{"resultStatus":"F","resultCode":"501","resultMsg":"System Error"}}}' }));
  if (path === '/paymentservices/qr/create') {
    if (!/^\d+\.\d{2}$/.test(j.body.amount) || j.body.businessType !== 'UPI_QR_CODE' || !j.body.posId) return signedReply({ resultInfo: { resultStatus: 'FAILURE', resultCode: 'QR_1005', resultMsg: 'Invalid Amount' } });
    if (orders[j.body.orderId]) return signedReply({ resultInfo: { resultStatus: 'FAILURE', resultCode: 'QR_1033', resultMsg: 'A QR Code with same order id already exists' } });
    const qrId = 'QR' + String(++n).padStart(10, '0');
    orders[j.body.orderId] = { orderId: j.body.orderId, amount: j.body.amount, status: 'PENDING', qrId };
    const am = qrAmountLie ? '1.00' : j.body.amount;
    return signedReply({ resultInfo: { resultStatus: 'SUCCESS', resultCode: 'QR_0001', resultMsg: 'SUCCESS' }, qrCodeId: qrId,
      qrData: 'upi://pay?pa=paytmqr' + n + '@paytm&pn=Chai%20Corner&tr=' + qrId + '&am=' + am + '&cu=INR&tn=' + j.body.orderId });
  }
  if (path === '/v3/order/status') {
    const o = orders[j.body.orderId];
    if (!o) return signedReply({ resultInfo: { resultStatus: 'NO_RECORD_FOUND', resultCode: '331', resultMsg: 'No Record Found' } });
    if (o.status === 'PENDING') return signedReply({ resultInfo: { resultStatus: 'PENDING', resultCode: '402', resultMsg: 'Looks like the payment is not complete.' }, orderId: o.orderId, txnAmount: o.amount, newField: 1 });
    return signedReply({ resultInfo: { resultStatus: o.status, resultCode: o.status === 'TXN_SUCCESS' ? '01' : '227', resultMsg: o.status }, txnId: o.txnId, bankTxnId: '1234', orderId: o.orderId,
      txnAmount: o.amount, txnType: 'SALE', gatewayName: 'PPBL', paymentMode: o.mode || 'UPI', txnDate: '2026-12-24 23:50:00' });
  }
  return { status: 404, text: '' };
};
function pays(orderId: string, amount?: string, mode = 'UPI') { const o = orders[orderId]; o.status = 'TXN_SUCCESS'; o.txnId = '20261224' + String(++n).padStart(12, '0'); o.mode = mode; if (amount) o.amount = amount; }
let clock = Date.now();
const deps: Deps = { getUserId: async (t) => (t.startsWith('tok-') ? t.slice(4) : null), rpc: realRpc, http: fakeHttp, now: () => clock,
  functionUrl: 'https://x.supabase.co/functions/v1/paytm', cronSecret: 'cron-' + 'q'.repeat(13) };
async function call(user: string | null, body: unknown, method = 'POST') {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' }; if (user) headers.Authorization = 'Bearer tok-' + user;
  const res = await handle(new Request('https://x/functions/v1/paytm', { method, headers, body: method === 'POST' ? (typeof body === 'string' ? body : JSON.stringify(body)) : undefined }), deps);
  return { status: res.status, json: await res.json().catch(() => null) };
}
async function hook(company: string, fields: Record<string, string>, asJson = false) {
  const res = await handle(new Request('https://x/functions/v1/paytm?webhook=' + company, { method: 'POST',
    headers: { 'Content-Type': asJson ? 'application/json' : 'application/x-www-form-urlencoded' }, body: asJson ? JSON.stringify(fields) : new URLSearchParams(fields).toString() }), deps);
  return { status: res.status, json: await res.json().catch(() => null) };
}
function age(id: string, s: number) { sql(`update public.online_payments set created_at = created_at - interval '${s} seconds', next_check_at = next_check_at - interval '${s} seconds' where id='${id}'`); }
const moOf = (id: string) => sql(`select merchant_order_id from public.online_payments where id='${id}'`);

sql(`delete from public.online_payments; delete from public.phonepe_tokens; delete from public.shop_payment_accounts; delete from vault.secrets;`);
const CONNECT = { action: 'connect', company_id: A, mid: MIDV, merchant_key: KEY, mode: 'test' };

// ---------- 3. connect ----------
let r = await call(null, { action: 'connect' }); check('MUST REFUSE: no sign-in', r.status === 401);
calls = [];
r = await call(U.manager, CONNECT); check('MUST REFUSE: manager connects Paytm', r.status === 403, r);
r = await call(U.ownerB, CONNECT); check('MUST REFUSE: another shop\'s owner', r.status === 403, r);
check('refused people never reach Paytm (no key testing)', calls.length === 0);
r = await call(U.owner, { ...CONNECT, merchant_key: 'short' }); check('MUST REFUSE: key not 16 characters (never sent)', r.status === 400 && calls.length === 0, r);
r = await call(U.owner, { ...CONNECT, mid: 'bad mid!' }); check('MUST REFUSE: bad MID', r.status === 400, r);
r = await call(U.owner, { ...CONNECT, merchant_key: 'w'.repeat(16) }); check('MUST REFUSE: keys Paytm rejects', r.status === 400 && /did not accept/.test(r.json.error), r);
check('rejected keys are not saved', sql(`select count(*) from public.shop_payment_accounts`) === '0');
r = await call(U.owner, CONNECT);
check('owner connects good test keys (checked with a signed status call)', r.status === 200 && r.json.provider === 'paytm' && r.json.mode === 'test' && calls.at(-1)!.path === '/v3/order/status', r);
check('webhook URL given for the Paytm dashboard', r.json.webhook_url === 'https://x.supabase.co/functions/v1/paytm?webhook=' + A);
check('reply never holds the merchant key', !JSON.stringify(r.json).includes(KEY));
check('merchant key only in Vault', sql(`select count(*) from vault.secrets where secret = '${KEY}'`) === '1' && sql(`select count(*) from public.shop_payment_accounts where key_id='${MIDV}' and provider='paytm'`) === '1');

// ---------- 4. create a dynamic QR ----------
r = await call(U.captain, { action: 'create', company_id: A, bill_ref: 'b1', amount_paise: 36800 }); check('MUST REFUSE: captain makes a QR', r.status === 403);
r = await call(U.cashier, { action: 'create', company_id: A, bill_ref: 'b1', amount_paise: 368.5 }); check('MUST REFUSE: paise fractions', r.status === 400);
calls = [];
r = await call(U.cashier, { action: 'create', company_id: A, bill_ref: 'b1', invoice_no: 'A/1', amount_paise: 36800 });
const p1 = r.json, sent = calls[0].body;
check('cashier gets a UPI QR for ₹368', r.status === 200 && p1.provider === 'paytm' && p1.status === 'created' && /^upi:\/\/pay\?/.test(p1.short_url) && /am=368\.00/.test(p1.short_url), r);
check('Paytm got: same orderId format, amount "368.00", UPI_QR_CODE, posId', /^KIRO[0-9a-f]{32}$/.test(sent.orderId) && sent.amount === '368.00' && sent.businessType === 'UPI_QR_CODE' && sent.posId === 'KIRO' && sent.mid === MIDV, sent);
check('QR expires in 10 minutes (Paytm default)', Math.abs(Date.parse(p1.expires_at) - Date.now() - 600000) < 15000, p1.expires_at);
r = await call(U.cashier, { action: 'create', company_id: A, bill_ref: 'b2', amount_paise: 5005 });
check('₹50.05 sent as "50.05"', calls.at(-1)!.body.amount === '50.05');
const p2 = r.json;
qrAmountLie = true;
r = await call(U.cashier, { action: 'create', company_id: A, bill_ref: 'b3', amount_paise: 2000 });
check('MUST REFUSE: QR whose amount differs from the bill is never shown', r.status === 502 && sql(`select status from public.online_payments where bill_ref='b3'`) === 'failed', r);
qrAmountLie = false;

// ---------- 5. status ----------
calls = [];
r = await call(U.cashier, { action: 'status', id: p1.id });
check('first check waits 20 s: Paytm not asked yet', r.json.status === 'created' && calls.length === 0);
age(p1.id, 21);
r = await call(U.cashier, { action: 'status', id: p1.id });
check('PENDING keeps waiting (never "failed")', r.json.status === 'created' && calls.length === 1, r);
age(p1.id, 3); pays(moOf(p1.id));
r = await call(U.cashier, { action: 'status', id: p1.id });
check('TXN_SUCCESS, exact amount → paid, UPI, Paytm txn id', r.json.status === 'paid' && r.json.method === 'upi' && /^20261224/.test(r.json.payment_id), r);
check('audit says Paytm', sql(`select count(*) from public.audit_log where action='Online payment received' and detail like 'Paytm%'`) !== '0');
r = await call(U.ownerB, { action: 'status', id: p1.id }); check('MUST REFUSE: other shop reads it', r.status === 404);
// wrong amount
age(p2.id, 25); pays(moOf(p2.id), '5.00');
r = await call(U.cashier, { action: 'status', id: p2.id });
check('MUST REFUSE: Paytm amount ≠ bill is not paid', r.status === 409 && sql(`select status from public.online_payments where id='${p2.id}'`) === 'failed', r);
// unsigned answer
r = await call(U.cashier, { action: 'create', company_id: A, bill_ref: 'b4', amount_paise: 1500 }); const p4 = r.json;
age(p4.id, 25); pays(moOf(p4.id)); badSig = true;
r = await call(U.cashier, { action: 'status', id: p4.id });
check('MUST REFUSE: a status answer with a wrong signature is not trusted', r.json.status === 'created', r);
badSig = false; age(p4.id, 3);
r = await call(U.cashier, { action: 'status', id: p4.id }); check('next correctly signed answer marks it paid', r.json.status === 'paid');
// failure
r = await call(U.cashier, { action: 'create', company_id: A, bill_ref: 'b5', amount_paise: 2500 }); const p5 = r.json;
orders[moOf(p5.id)].status = 'TXN_FAILURE'; age(p5.id, 25);
r = await call(U.cashier, { action: 'status', id: p5.id }); check('TXN_FAILURE → failed', r.json.status === 'failed');
// expired with nobody paying
r = await call(U.cashier, { action: 'create', company_id: A, bill_ref: 'b6', amount_paise: 2600 }); const p6 = r.json;
delete orders[moOf(p6.id)];
sql(`update public.online_payments set expires_at = now() - interval '6 minutes', next_check_at = now() where id='${p6.id}'`);
r = await call(U.cashier, { action: 'status', id: p6.id }); check('no record 5 minutes after the QR expired → expired', r.json.status === 'expired', r);
// cancel
r = await call(U.cashier, { action: 'create', company_id: A, bill_ref: 'b7', amount_paise: 2700 }); const p7 = r.json;
r = await call(U.cashier, { action: 'cancel', id: p7.id }); check('cancel keeps it open and says so', r.json.status === 'created' && r.json.cannot_cancel === true);

// ---------- 6. webhook ----------
const mo7 = moOf(p7.id); pays(mo7, '27.00', 'CC');
const wf = { MID: MIDV, ORDERID: mo7, TXNAMOUNT: '27.00', STATUS: 'TXN_SUCCESS', TXNID: orders[mo7].txnId!, PAYMENTMODE: 'CC', CURRENCY: 'INR', RESPCODE: '01' };
let h = await hook(A, { ...wf, CHECKSUMHASH: await PaytmChecksum.generateSignature({ ...wf }, 'z'.repeat(16)) });
check('MUST REFUSE: webhook signed with the wrong key', h.status === 401, h);
h = await hook(A, { ...wf }); check('MUST REFUSE: webhook without CHECKSUMHASH', h.status === 401);
h = await hook('bbbbbbbb-0000-0000-0000-000000000099', { ...wf, CHECKSUMHASH: await PaytmChecksum.generateSignature({ ...wf }, KEY) });
check('MUST REFUSE: webhook for a shop without Paytm', h.status === 404);
h = await hook(A, { ...wf, CHECKSUMHASH: await PaytmChecksum.generateSignature({ ...wf }, KEY) });
check('checked webhook, confirmed by Status API → paid (card), before the next scheduled check', h.status === 200 && sql(`select status||'/'||method from public.online_payments where id='${p7.id}'`) === 'paid/card', h);
h = await hook(A, { ...wf, CHECKSUMHASH: await PaytmChecksum.generateSignature({ ...wf }, KEY) }, true);
check('repeated webhook (as JSON) is harmless', h.status === 200 && sql(`select count(*) from public.online_payments where id='${p7.id}' and status='paid'`) === '1');

// ---------- 7. reconcile job, down, disconnect ----------
r = await call(U.cashier, { action: 'create', company_id: A, bill_ref: 'b8', amount_paise: 2800 }); const p8 = r.json;
pays(moOf(p8.id)); age(p8.id, 25);
let res = await handle(new Request('https://x/functions/v1/paytm?reconcile=1', { method: 'POST', headers: { 'x-kiro-cron': 'nope' } }), deps);
check('MUST REFUSE: reconcile without the job secret', res.status === 401);
res = await handle(new Request('https://x/functions/v1/paytm?reconcile=1', { method: 'POST', headers: { 'x-kiro-cron': 'cron-' + 'q'.repeat(13) } }), deps);
check('reconcile job marks the late payment paid', res.status === 200 && sql(`select status from public.online_payments where id='${p8.id}'`) === 'paid');
down = true;
r = await call(U.cashier, { action: 'create', company_id: A, bill_ref: 'b9', amount_paise: 1000 });
check('Paytm unreachable: plain message, row closed as failed', r.status === 502 && /Could not reach Paytm/.test(r.json.error) && sql(`select status from public.online_payments where bill_ref='b9'`) === 'failed', r);
down = false;
check('Razorpay and PhonePe functions cannot read a Paytm account', sql(`set role service_role; select count(*) from public.pay_keys_for('${A}','${U.owner}')`) === '0'
  && sql(`set role service_role; select count(*) from public.pp_creds_for('${A}','${U.owner}')`) === '0');
r = await call(U.owner, { action: 'disconnect', company_id: A });
check('owner disconnects: account and key removed, audit says Paytm', r.status === 200 && sql(`select count(*) from public.shop_payment_accounts`) === '0' && sql(`select count(*) from vault.secrets`) === '0'
  && sql(`select count(*) from public.audit_log where action='Paytm disconnected'`) === '1');
check('paid payments kept', sql(`select count(*) from public.online_payments where status='paid'`) === '4');

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

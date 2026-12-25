// KIRO online bill payments through the shop's own Paytm for Business account (owner request 24 Dec 2026).
// Product: Paytm Dynamic QR. The cashier's screen shows a UPI QR for exactly the bill; the customer pays from any UPI app.
// Paytm's rules (paytmpayments.com/docs, read 24 Dec 2026):
//  * Create QR Code API: POST /paymentservices/qr/create, body {mid, orderId, amount "368.00", businessType UPI_QR_CODE,
//    posId, ...}, head {version v1, signature}. The answer gives qrCodeId and qrData (the UPI QR text). Default life 10 min.
//  * Transaction Status API: POST /v3/order/status {mid, orderId}. resultStatus TXN_SUCCESS / TXN_FAILURE / PENDING /
//    NO_RECORD_FOUND (code 331). Paytm: always confirm with this API before treating an order as paid.
//  * Every request is signed over the body with the Merchant Key (Paytm's checksum: SHA-256 of "body|salt" + 4-character
//    salt, AES-128-CBC with IV "@@@@&&&&####$$$$", base64), the same as Paytm's official PaytmChecksum library.
//  * Payment Status webhook (set in the Paytm dashboard): form fields + CHECKSUMHASH over the sorted values joined with "|".
//    KIRO checks the checksum and then still asks the Status API before changing a bill.
// No Deno or npm imports, so the same code runs in the Edge Function and in local tests (Web Crypto is in both).

export type RpcResult = { data: unknown; error: { message: string } | null };
export type HttpResult = { status: number; text: string };
export interface Deps {
  getUserId(token: string): Promise<string | null>;
  rpc(name: string, args: Record<string, unknown>): Promise<RpcResult>;
  http(url: string, body: string): Promise<HttpResult>;   // POST application/json
  now(): number;
  functionUrl: string;
  cronSecret: string;
}

export const PAYTM = {
  test: 'https://securestage.paytmpayments.com',
  live: 'https://secure.paytmpayments.com',
};
const IV = new TextEncoder().encode('@@@@&&&&####$$$$');
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MID = /^[A-Za-z0-9]{5,40}$/;
const BILL_REF = /^[A-Za-z0-9_-]{1,64}$/;
const TXN_ID = /^[A-Za-z0-9_-]{6,64}$/;
const MAX_BODY = 4096, MAX_WEBHOOK = 65536;

// ---------- Paytm checksum (same result as Paytm's PaytmChecksum library) ----------
const enc = new TextEncoder();
function b64(bytes: Uint8Array): string { let s = ''; for (const x of bytes) s += String.fromCharCode(x); return btoa(s); }
function unb64(s: string): Uint8Array { const bin = atob(s); const out = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i); return out; }
async function sha256hex(s: string): Promise<string> {
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(s)));
  return Array.from(h, (x) => x.toString(16).padStart(2, '0')).join('');
}
async function aesKey(key: string): Promise<CryptoKey> {
  const raw = enc.encode(key);
  if (raw.length !== 16) throw new Error('merchant key must be 16 bytes');
  return crypto.subtle.importKey('raw', raw, { name: 'AES-CBC' }, false, ['encrypt', 'decrypt']);
}
export async function paytmSign(text: string, key: string, salt?: string): Promise<string> {
  const s = salt ?? b64(crypto.getRandomValues(new Uint8Array(3)));           // 3 random bytes = 4 characters, as Paytm's library
  const hash = (await sha256hex(text + '|' + s)) + s;
  return b64(new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-CBC', iv: IV }, await aesKey(key), enc.encode(hash))));
}
export async function paytmVerify(text: string, key: string, checksum: string): Promise<boolean> {
  try {
    const plain = new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-CBC', iv: IV }, await aesKey(key), unb64(checksum)));
    if (plain.length < 68) return false;
    const salt = plain.slice(-4);
    const want = (await sha256hex(text + '|' + salt)) + salt;
    if (want.length !== plain.length) return false;
    let x = 0; for (let i = 0; i < want.length; i++) x |= want.charCodeAt(i) ^ plain.charCodeAt(i);
    return x === 0;
  } catch { return false; }
}
/** Form parameters as Paytm signs them: values in key order, joined with "|", without CHECKSUMHASH. */
export function paytmParamString(p: Record<string, string>): string {
  return Object.keys(p).filter((k) => k !== 'CHECKSUMHASH').sort().map((k) => (p[k] == null ? '' : String(p[k]))).join('|');
}
/** The exact text of the "body" object inside a JSON response, so its signature is checked on the bytes Paytm signed. */
export function rawBody(text: string): string | null {
  const i = text.indexOf('"body"'); if (i < 0) return null;
  const start = text.indexOf('{', i); if (start < 0) return null;
  let depth = 0, inStr = false;
  for (let j = start; j < text.length; j++) {
    const c = text[j];
    if (inStr) { if (c === '\\') j++; else if (c === '"') inStr = false; continue; }
    if (c === '"') inStr = true; else if (c === '{') depth++; else if (c === '}') { depth--; if (depth === 0) return text.slice(start, j + 1); }
  }
  return null;
}

// ---------- plumbing ----------
export const CORS: Record<string, string> = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
  'Access-Control-Max-Age': '86400',
};
class Fail extends Error { status: number; constructor(status: number, message: string) { super(message); this.status = status; } }
function reply(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { ...CORS, 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
}
function dbFail(e: { message: string }): Fail {
  const m = String(e.message || ''), words = m.includes(':') ? m.slice(m.indexOf(':') + 1).trim() : '';
  if (m.startsWith('not_allowed')) return new Fail(403, words || 'You are not allowed to do this.');
  if (m.startsWith('plan_ended')) return new Fail(403, 'This shop’s KIRO plan has ended.');
  if (m.startsWith('invalid_input')) return new Fail(400, words ? words[0].toUpperCase() + words.slice(1) + '.' : 'Something in the request is not right.');
  if (m.startsWith('too_many')) return new Fail(429, 'Too many payments in 10 minutes. Wait a little and try again.');
  if (m.startsWith('amount_mismatch')) return new Fail(409, 'Paytm shows a different amount. Check the Paytm dashboard before giving change or food.');
  return new Fail(500, 'The server had a problem. Try again.');
}
async function rpc(d: Deps, name: string, args: Record<string, unknown>) { const r = await d.rpc(name, args); if (r.error) throw dbFail(r.error); return r.data; }

type Creds = { mid: string; merchant_key: string; mode: 'test' | 'live' };
async function credsFor(d: Deps, company: string, user: string | null): Promise<Creds> {
  const rows = (await rpc(d, 'pt_creds_for', { p_company: company, p_user: user })) as Creds[] | null;
  if (!rows || !rows[0]) throw new Fail(409, 'Paytm is not connected for this shop. The owner connects it in Settings → Business → Online payments.');
  return rows[0];
}
// One signed call to Paytm. Returns the parsed body, and whether Paytm's own signature on it checked out.
async function paytmCall(d: Deps, c: { mid: string; merchant_key: string; mode: 'test' | 'live' }, path: string, body: Record<string, unknown>) {
  const bodyText = JSON.stringify(body);
  const head = { version: 'v1', requestTimestamp: String(Math.floor(d.now() / 1000)), channelId: 'WEB', signature: await paytmSign(bodyText, c.merchant_key) };
  let r: HttpResult;
  try { r = await d.http(PAYTM[c.mode] + path, '{"body":' + bodyText + ',"head":' + JSON.stringify(head) + '}'); }
  catch { throw new Fail(502, 'Could not reach Paytm. Check the internet and try again.'); }
  let j: any = null; try { j = JSON.parse(r.text); } catch { j = null; }
  const b = j && j.body, raw = rawBody(r.text || ''), sig = j && j.head && j.head.signature;
  const signed = !!(raw && typeof sig === 'string' && await paytmVerify(raw, c.merchant_key, sig));
  return { http: r.status, body: b, signed };
}
async function statusOf(d: Deps, c: Creds, orderId: string) {
  return paytmCall(d, c, '/v3/order/status', { mid: c.mid, orderId });
}

type Row = { id: string; company_id: string; status: string; amount_paise: number; merchant_order_id: string; gateway_order_id: string | null;
  qr_data: string | null; gateway_txn_id: string | null; method: string | null; mode: string; expires_at: string | null; provider: string };
async function rowFor(d: Deps, id: string, user: string): Promise<Row> {
  const rows = (await rpc(d, 'pay_get', { p_id: id, p_user: user })) as Row[] | null;
  if (!rows || !rows[0] || rows[0].provider !== 'paytm') throw new Fail(404, 'This payment was not found for your shop.');
  return rows[0];
}
async function rowByOrder(d: Deps, company: string, mo: string): Promise<Row | null> {
  const rows = (await rpc(d, 'pt_find', { p_company: company, p_merchant_order: mo })) as Row[] | null;
  return rows && rows[0] ? rows[0] : null;
}
function view(r: Row, extra: Record<string, unknown> = {}) {
  return { id: r.id, provider: 'paytm', status: r.status, amount_paise: Number(r.amount_paise), short_url: r.qr_data,
    payment_id: r.gateway_txn_id, method: r.method, mode: r.mode, expires_at: r.expires_at, ...extra };
}
function rupees(paise: number): string { return Math.floor(paise / 100) + '.' + String(paise % 100).padStart(2, '0'); }
function paiseOf(v: unknown): number | null {
  const s = String(v ?? ''); if (!/^\d{1,9}(\.\d{1,2})?$/.test(s)) return null;
  const [r, p = ''] = s.split('.'); return Number(r) * 100 + Number((p + '00').slice(0, 2));
}
function methodOf(m: string): string {
  switch (String(m || '').toUpperCase()) { case 'UPI': return 'upi'; case 'CC': case 'DC': return 'card'; case 'NB': return 'netbanking'; case 'PPI': return 'wallet'; default: return 'other'; }
}
async function mark(d: Deps, id: string, status: string, txn: string | null, method: string | null, amount: number | null, reason: string | null) {
  return rpc(d, 'pay_mark', { p_id: id, p_status: status, p_payment: txn, p_method: method, p_amount_paid: amount, p_reason: reason });
}

// Asks Paytm (on the schedule, unless forced by a checked webhook) and records the answer.
async function refresh(d: Deps, row: Row, user: string | null, force = false): Promise<Row> {
  if (row.status !== 'created') return row;
  if (!force && !(await rpc(d, 'pp_take_check', { p_id: row.id }))) return row;
  const c = await credsFor(d, row.company_id, user);
  const s = await statusOf(d, c, row.merchant_order_id);
  const b = s.body || {}, ri = b.resultInfo || {};
  if (s.http !== 200 || !s.signed) return row;                       // unsigned or unreadable: never trusted, ask again later
  const st = String(ri.resultStatus || ''), amt = Number(row.amount_paise);
  if (st === 'TXN_SUCCESS') {
    if (b.orderId !== row.merchant_order_id || paiseOf(b.txnAmount) !== amt || !TXN_ID.test(String(b.txnId))) {
      await d.rpc('pay_mark', { p_id: row.id, p_status: 'failed', p_payment: null, p_method: null, p_amount_paid: null, p_reason: 'Amount or order from Paytm did not match the bill' });
      throw new Fail(409, 'Paytm shows a different amount for this payment. Check the Paytm dashboard before giving change or food.');
    }
    await mark(d, row.id, 'paid', String(b.txnId), methodOf(b.paymentMode), amt, null);
  } else if (st === 'TXN_FAILURE') {
    await mark(d, row.id, 'failed', null, null, null, 'Paytm: ' + String(ri.resultCode || '') + ' ' + String(ri.resultMsg || '').slice(0, 80));
  } else if (st === 'NO_RECORD_FOUND' && row.expires_at && Date.parse(row.expires_at) + 5 * 60_000 < d.now()) {
    await mark(d, row.id, 'expired', null, null, null, 'QR expired without a payment');   // nobody paid, 5 minutes after the QR's life
  } else {
    return row;                                                      // PENDING or not paid yet: keep waiting
  }
  return (await rowByOrder(d, row.company_id, row.merchant_order_id)) || row;
}

async function act(d: Deps, user: string, b: any) {
  switch (b.action) {
    case 'connect': {
      const company = String(b.company_id || ''), mid = String(b.mid || '').trim(), key = String(b.merchant_key || '');
      const mode = b.mode === 'live' ? 'live' : b.mode === 'test' ? 'test' : '';
      if (!UUID.test(company)) throw new Fail(400, 'Shop is missing.');
      if (!MID.test(mid)) throw new Fail(400, 'Copy the MID again from the Paytm dashboard (API Keys).');
      if (key.length !== 16 || /\s/.test(key)) throw new Fail(400, 'The Merchant Key has 16 characters. Copy it again from the Paytm dashboard (API Keys).');
      if (!mode) throw new Fail(400, 'Choose Test or Live.');
      if ((await rpc(d, 'pay_role', { p_company: company, p_user: user })) !== 'owner') throw new Fail(403, 'Only the owner can connect Paytm.');
      // Keys are checked by asking the status of an order that cannot exist: right keys give "No Record Found" (331), signed.
      const probe = await statusOf(d, { mid, merchant_key: key, mode }, 'KIROCHECK' + Math.floor(d.now() / 1000));
      const ri = (probe.body && probe.body.resultInfo) || {};
      if (!(probe.http === 200 && probe.signed && (ri.resultStatus === 'NO_RECORD_FOUND' || String(ri.resultCode) === '331'))) {
        throw new Fail(400, probe.http >= 500 ? 'Paytm could not check these keys. Try again.' : 'Paytm did not accept these keys. Check the MID, Merchant Key and Test/Live.');
      }
      const saved = await rpc(d, 'pt_save_account', { p_company: company, p_user: user, p_mid: mid, p_key: key, p_mode: mode });
      return { ...(saved as object), webhook_url: d.functionUrl + '?webhook=' + company };
    }
    case 'disconnect': {
      const company = String(b.company_id || '');
      if (!UUID.test(company)) throw new Fail(400, 'Shop is missing.');
      await rpc(d, 'pay_remove_keys', { p_company: company, p_user: user });
      return { ok: true };
    }
    case 'create': {
      const company = String(b.company_id || ''), billRef = String(b.bill_ref || ''), invoice = b.invoice_no == null ? null : String(b.invoice_no).slice(0, 40);
      const amount = b.amount_paise;
      if (!UUID.test(company)) throw new Fail(400, 'Shop is missing.');
      if (!BILL_REF.test(billRef)) throw new Fail(400, 'Bill is missing.');
      if (!Number.isSafeInteger(amount) || amount < 100 || amount > 50000000) throw new Fail(400, 'Online payments must be between ₹1 and ₹5,00,000.');
      const c = await credsFor(d, company, user);
      const st = (await rpc(d, 'pt_begin', { p_company: company, p_user: user, p_bill_ref: billRef, p_invoice: invoice, p_amount: amount, p_mode: c.mode })) as { id: string; merchant_order_id: string };
      let r;
      try {
        r = await paytmCall(d, c, '/paymentservices/qr/create', { mid: c.mid, orderId: st.merchant_order_id, amount: rupees(amount),
          businessType: 'UPI_QR_CODE', posId: 'KIRO', imageRequired: false, ...(invoice ? { invoiceDetails: invoice } : {}) });
      } catch (e) {
        await d.rpc('pay_mark', { p_id: st.id, p_status: 'failed', p_payment: null, p_method: null, p_amount_paid: null, p_reason: 'Paytm not reached' });
        throw e;
      }
      const rb = r.body || {}, ri = rb.resultInfo || {}, qr = typeof rb.qrData === 'string' ? rb.qrData : '';
      if (r.http !== 200 || ri.resultStatus !== 'SUCCESS' || !/^upi:\/\/pay\?/.test(qr) || qr.length > 1024 || !/^[A-Za-z0-9_.:-]{4,100}$/.test(String(rb.qrCodeId))) {
        await d.rpc('pay_mark', { p_id: st.id, p_status: 'failed', p_payment: null, p_method: null, p_amount_paid: null, p_reason: ('Paytm: ' + (ri.resultMsg || 'QR not made')).slice(0, 200) });
        throw new Fail(502, ri.resultMsg ? 'Paytm says: ' + String(ri.resultMsg).slice(0, 160) : 'Paytm could not make the payment QR. Try again.');
      }
      // The QR must be for exactly this bill: the amount inside the UPI text has to match.
      const am = /[?&]am=([0-9.]+)/.exec(qr);
      if (am && paiseOf(am[1]) !== amount) {
        await d.rpc('pay_mark', { p_id: st.id, p_status: 'failed', p_payment: null, p_method: null, p_amount_paid: null, p_reason: 'QR amount did not match the bill' });
        throw new Fail(502, 'Paytm made a QR for a different amount. Try again.');
      }
      await rpc(d, 'pt_qr_created', { p_id: st.id, p_qr_id: String(rb.qrCodeId), p_qr_data: qr });
      return view(await rowFor(d, st.id, user));
    }
    case 'status': {
      const id = String(b.id || '');
      if (!UUID.test(id)) throw new Fail(400, 'Payment is missing.');
      return view(await refresh(d, await rowFor(d, id, user), user));
    }
    case 'cancel': {
      // Paytm documents no way to cancel a dynamic QR: KIRO checks once more and keeps waiting until it is paid or expires.
      const id = String(b.id || '');
      if (!UUID.test(id)) throw new Fail(400, 'Payment is missing.');
      const row = await refresh(d, await rowFor(d, id, user), user);
      return view(row, row.status === 'created' ? { cannot_cancel: true } : {});
    }
    default:
      throw new Fail(400, 'Unknown action.');
  }
}

// Paytm's Payment Status webhook for one shop: POST ...?webhook=<company id> (form fields, or JSON).
async function webhook(req: Request, d: Deps, company: string): Promise<Response> {
  if (!UUID.test(company)) return reply(404, { error: 'not found' });
  const text = await req.text();
  if (text.length > MAX_WEBHOOK) return reply(413, { error: 'too large' });
  let p: Record<string, string> = {};
  try {
    if (/^\s*\{/.test(text)) { const j = JSON.parse(text); for (const k of Object.keys(j)) p[k] = j[k] == null ? '' : String(j[k]); }
    else new URLSearchParams(text).forEach((v, k) => { p[k] = v; });
  } catch { return reply(400, { error: 'bad body' }); }
  let c: Creds;
  try { c = await credsFor(d, company, null); } catch { return reply(404, { error: 'not found' }); }
  if (!p.CHECKSUMHASH || !(await paytmVerify(paytmParamString(p), c.merchant_key, p.CHECKSUMHASH))) return reply(401, { error: 'unauthorized' });
  if (p.MID !== c.mid || !/^KIRO[0-9a-f]{32}$/.test(String(p.ORDERID || ''))) return reply(200, { ok: true, ignored: true });
  const row = await rowByOrder(d, company, p.ORDERID);
  if (!row) return reply(200, { ok: true, ignored: true });
  try { await refresh(d, row, null, true); } catch { /* recorded, or left for the next check */ }
  return reply(200, { ok: true });
}

async function sweep(d: Deps): Promise<Response> {
  const due = ((await rpc(d, 'pp_due', { p_limit: 50 })) as { id: string; company_id: string; provider: string }[] | null) || [];
  let checked = 0;
  for (const x of due.filter((y) => y.provider === 'paytm')) {
    const rows = (await rpc(d, 'pay_get_server', { p_id: x.id })) as Row[] | null;
    if (rows && rows[0]) { try { await refresh(d, rows[0], null); checked++; } catch { /* next round */ } }
  }
  return reply(200, { ok: true, checked });
}

function sameText(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let x = 0; for (let i = 0; i < a.length; i++) x |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return x === 0;
}

export async function handle(req: Request, d: Deps): Promise<Response> {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: CORS });
  if (req.method !== 'POST') return reply(405, { error: 'Use POST.' });
  const url = new URL(req.url);
  try {
    if (url.searchParams.has('webhook')) return await webhook(req, d, String(url.searchParams.get('webhook')));
    if (url.searchParams.has('reconcile')) {
      if (!d.cronSecret || !sameText(String(req.headers.get('x-kiro-cron') || ''), d.cronSecret)) return reply(401, { error: 'unauthorized' });
      return await sweep(d);
    }
    const auth = req.headers.get('Authorization') || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
    const user = token ? await d.getUserId(token) : null;
    if (!user) throw new Fail(401, 'Sign in again to take online payments.');
    const text = await req.text();
    if (text.length > MAX_BODY) throw new Fail(413, 'Request too large.');
    let body: any;
    try { body = JSON.parse(text); } catch { throw new Fail(400, 'Request is not valid.'); }
    if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Fail(400, 'Request is not valid.');
    return reply(200, await act(d, user, body));
  } catch (e) {
    if (e instanceof Fail) return reply(e.status, { error: e.message });
    return reply(500, { error: 'The server had a problem. Try again.' });
  }
}

// ---------- Table QR guests (0020): called only by the server's "table" function, never by a phone ----------
// Paytm gives a UPI payment link (upi://pay?...): on the customer's own phone it opens their UPI app.
export async function guestCreate(d: Deps, company: string, p: { id: string; merchant_order_id: string }, amount: number, invoice: string): Promise<{ upi: string }> {
  const c = await credsFor(d, company, null);
  let r;
  try {
    r = await paytmCall(d, c, '/paymentservices/qr/create', { mid: c.mid, orderId: p.merchant_order_id, amount: rupees(amount),
      businessType: 'UPI_QR_CODE', posId: 'KIRO', imageRequired: false, invoiceDetails: invoice.slice(0, 40) });
  } catch (e) { await d.rpc('pay_mark', { p_id: p.id, p_status: 'failed', p_payment: null, p_method: null, p_amount_paid: null, p_reason: 'Paytm not reached' }); throw e; }
  const rb = r.body || {}, ri = rb.resultInfo || {}, qr = typeof rb.qrData === 'string' ? rb.qrData : '';
  const am = /[?&]am=([0-9.]+)/.exec(qr);
  if (r.http !== 200 || ri.resultStatus !== 'SUCCESS' || !/^upi:\/\/pay\?/.test(qr) || qr.length > 1024 || !/^[A-Za-z0-9_.:-]{4,100}$/.test(String(rb.qrCodeId)) || (am && paiseOf(am[1]) !== amount)) {
    await d.rpc('pay_mark', { p_id: p.id, p_status: 'failed', p_payment: null, p_method: null, p_amount_paid: null, p_reason: ('Paytm: ' + (ri.resultMsg || 'QR not made')).slice(0, 200) });
    throw new Fail(502, 'The payment could not be started. Please pay at the counter.');
  }
  await rpc(d, 'pt_qr_created', { p_id: p.id, p_qr_id: String(rb.qrCodeId), p_qr_data: qr });
  return { upi: qr };
}
export async function guestRefresh(d: Deps, paymentId: string): Promise<void> {
  const rows = (await rpc(d, 'pay_get_server', { p_id: paymentId })) as Row[] | null;
  if (rows && rows[0] && rows[0].provider === 'paytm') await refresh(d, rows[0], null);
}
export { Fail as PaytmFail };

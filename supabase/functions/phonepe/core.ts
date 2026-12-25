// KIRO online bill payments through the shop's own PhonePe Payment Gateway account (Standard Checkout v2).
// Built to PhonePe's developer rules (developer.phonepe.com, "Merchant Integration Checklist", checked 24 Dec 2026):
//  * Auth: POST /v1/oauth/token (form: client_id, client_version, client_secret, grant_type=client_credentials).
//    The token is reused until 5 minutes before expires_at; a new one is asked for only then (not before every call).
//  * Pay: POST /checkout/v2/pay with a unique merchantOrderId, amount in paise, expireAfter 300-3600 s,
//    paymentFlow.type = PG_CHECKOUT and merchantUrls.redirectUrl. No empty udf fields. Header "Authorization: O-Bearer <token>".
//    PhonePe's redirectUrl (the checkout page) is used exactly as received.
//  * Status: GET /checkout/v2/order/{merchantOrderId}/status. Only the root "state" decides (COMPLETED / FAILED / PENDING),
//    the response is read loosely, and checks follow PhonePe's schedule (first after 20 s, then 3/6/10/30 s, then 1 min).
//  * Webhook: Authorization header must equal SHA256(username:password). Event from "event" (not the old "type"),
//    state from payload.state. Before changing a bill, KIRO also confirms with the Order Status API.
//  * PENDING is never shown as failed: the bill waits, and a reconcile job keeps checking until COMPLETED or FAILED.
// Refunds are done by the owner in the PhonePe Business Dashboard (KIRO does not call the Refund API).
// No Deno or npm imports here, so the same code runs in the Edge Function and in local tests.

export type RpcResult = { data: unknown; error: { message: string } | null };
export type HttpResult = { status: number; json: any };
export interface Deps {
  getUserId(token: string): Promise<string | null>;
  rpc(name: string, args: Record<string, unknown>): Promise<RpcResult>;
  http(method: 'GET' | 'POST', url: string, headers: Record<string, string>, body?: string): Promise<HttpResult>;
  sha256hex(text: string): Promise<string>;
  now(): number;              // ms
  functionUrl: string;        // https://<project>.supabase.co/functions/v1/phonepe
  cronSecret: string;         // shared secret of the reconcile job ('' = job off)
}

export const PHONEPE = {
  test: { auth: 'https://api-preprod.phonepe.com/apis/pg-sandbox/v1/oauth/token', pg: 'https://api-preprod.phonepe.com/apis/pg-sandbox' },
  live: { auth: 'https://api.phonepe.com/apis/identity-manager/v1/oauth/token', pg: 'https://api.phonepe.com/apis/pg' },
};
const EXPIRE_AFTER = 900;          // 15 minutes (PhonePe allows 300-3600 seconds for Standard Checkout)
const TOKEN_SLACK_MS = 5 * 60_000; // renew 5 minutes before expires_at
const REDIRECT_BACK = 'https://www.kirobill.com/';   // the customer's phone returns to the KIRO home page, not the shop app
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const CLIENT_ID = /^[A-Za-z0-9_-]{4,80}$/;
const BILL_REF = /^[A-Za-z0-9_-]{1,64}$/;
const GW_ID = /^[A-Za-z0-9_-]{6,64}$/;
const MAX_BODY = 4096, MAX_WEBHOOK = 65536;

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
  if (m.startsWith('amount_mismatch')) return new Fail(409, 'PhonePe shows a different amount. Check the PhonePe Business Dashboard before giving change or food.');
  return new Fail(500, 'The server had a problem. Try again.');
}
async function rpc(d: Deps, name: string, args: Record<string, unknown>) { const r = await d.rpc(name, args); if (r.error) throw dbFail(r.error); return r.data; }
async function call(d: Deps, method: 'GET' | 'POST', url: string, headers: Record<string, string>, body?: string): Promise<HttpResult> {
  try { return await d.http(method, url, headers, body); } catch { throw new Fail(502, 'Could not reach PhonePe. Check the internet and try again.'); }
}
function ppWords(r: HttpResult, fallback: string): string {
  const j = r && r.json, m = j && (typeof j.message === 'string' ? j.message : typeof j.code === 'string' ? j.code : '');
  return m ? 'PhonePe says: ' + String(m).slice(0, 160) : fallback;
}
// Constant-time compare of two hex strings.
function sameHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let x = 0; for (let i = 0; i < a.length; i++) x |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return x === 0;
}

type Creds = { client_id: string; client_version: number; client_secret: string; mode: 'test' | 'live'; webhook_hash: string;
  access_token: string | null; token_expires_at: string | null };
async function credsFor(d: Deps, company: string, user: string | null): Promise<Creds> {
  const rows = (await rpc(d, 'pp_creds_for', { p_company: company, p_user: user })) as Creds[] | null;
  if (!rows || !rows[0]) throw new Fail(409, 'PhonePe is not connected for this shop. The owner connects it in Settings → Business → Online payments.');
  return rows[0];
}
async function newToken(d: Deps, mode: 'test' | 'live', id: string, version: number, secret: string): Promise<{ token: string; expiresMs: number; r: HttpResult }> {
  const form = new URLSearchParams({ client_id: id, client_version: String(version), client_secret: secret, grant_type: 'client_credentials' }).toString();
  const r = await call(d, 'POST', PHONEPE[mode].auth, { 'Content-Type': 'application/x-www-form-urlencoded' }, form);
  const j = r.json || {}, exp = Number(j.expires_at) * 1000;
  if (r.status !== 200 || typeof j.access_token !== 'string' || j.access_token.length < 10 || !Number.isFinite(exp)) return { token: '', expiresMs: 0, r };
  return { token: j.access_token, expiresMs: exp, r };
}
// The saved token while it has more than 5 minutes left; otherwise a new one (PhonePe rule).
async function tokenFor(d: Deps, company: string, c: Creds, force = false): Promise<string> {
  const left = c.token_expires_at ? Date.parse(c.token_expires_at) - d.now() : -1;
  if (!force && c.access_token && left > TOKEN_SLACK_MS) return c.access_token;
  const t = await newToken(d, c.mode, c.client_id, c.client_version, c.client_secret);
  if (!t.token) throw new Fail(502, t.r.status === 401 || t.r.status === 400 ? 'PhonePe no longer accepts this shop’s keys. The owner should connect PhonePe again.' : ppWords(t.r, 'PhonePe did not give a sign-in token. Try again.'));
  await rpc(d, 'pp_token_save', { p_company: company, p_token: t.token, p_expires_at: new Date(t.expiresMs).toISOString() });
  c.access_token = t.token; c.token_expires_at = new Date(t.expiresMs).toISOString();
  return t.token;
}
// One PhonePe API call with the token; on 401 the token is renewed once and the call repeated.
async function pg(d: Deps, company: string, c: Creds, method: 'GET' | 'POST', path: string, body?: unknown): Promise<HttpResult> {
  for (let attempt = 0; attempt < 2; attempt++) {
    const tok = await tokenFor(d, company, c, attempt === 1);
    const r = await call(d, method, PHONEPE[c.mode].pg + path, { 'Content-Type': 'application/json', Authorization: 'O-Bearer ' + tok },
      body === undefined ? undefined : JSON.stringify(body));
    if (r.status !== 401) return r;
  }
  throw new Fail(502, 'PhonePe no longer accepts this shop’s keys. The owner should connect PhonePe again.');
}

type Row = { id: string; company_id: string; status: string; amount_paise: number; merchant_order_id: string; gateway_order_id: string | null;
  checkout_url: string | null; gateway_txn_id: string | null; method: string | null; mode: string; expires_at: string | null; provider: string };
async function rowFor(d: Deps, id: string, user: string): Promise<Row> {
  const rows = (await rpc(d, 'pay_get', { p_id: id, p_user: user })) as Row[] | null;
  if (!rows || !rows[0] || rows[0].provider !== 'phonepe') throw new Fail(404, 'This payment was not found for your shop.');
  return rows[0];
}
async function rowByOrder(d: Deps, company: string, mo: string): Promise<Row | null> {
  const rows = (await rpc(d, 'pp_find', { p_company: company, p_merchant_order: mo })) as Row[] | null;
  return rows && rows[0] ? rows[0] : null;
}
// Same shape the app already uses for Razorpay: short_url is the page the customer opens.
function view(r: Row, extra: Record<string, unknown> = {}) {
  return { id: r.id, provider: 'phonepe', status: r.status, amount_paise: Number(r.amount_paise), short_url: r.checkout_url,
    payment_id: r.gateway_txn_id, method: r.method, mode: r.mode, expires_at: r.expires_at, ...extra };
}
function methodOf(mode: string): string {
  const m = String(mode || '').toUpperCase();
  if (m.startsWith('UPI')) return 'upi';
  if (m.includes('CARD')) return 'card';
  if (m.includes('NET_BANKING') || m === 'NETBANKING') return 'netbanking';
  if (m.includes('WALLET')) return 'wallet';
  return 'other';
}
async function mark(d: Deps, id: string, status: string, txn: string | null, method: string | null, amount: number | null, reason: string | null) {
  return rpc(d, 'pay_mark', { p_id: id, p_status: status, p_payment: txn, p_method: method, p_amount_paid: amount, p_reason: reason });
}

// Asks PhonePe (only when the schedule allows, unless forced by a verified webhook) and records the answer.
async function refresh(d: Deps, row: Row, user: string | null, force = false): Promise<Row> {
  if (row.status !== 'created') return row;
  if (!force && !(await rpc(d, 'pp_take_check', { p_id: row.id }))) return row;   // too early by PhonePe's schedule
  const c = await credsFor(d, row.company_id, user);
  const r = await pg(d, row.company_id, c, 'GET', '/checkout/v2/order/' + encodeURIComponent(row.merchant_order_id) + '/status');
  const j = r.json || {};
  if (r.status !== 200) return row;          // not known yet or PhonePe busy: try again on the next slot
  const state = String(j.state || '');
  const amt = Number(row.amount_paise);
  if (state === 'COMPLETED') {
    const paid = (Array.isArray(j.paymentDetails) ? j.paymentDetails : []).filter((p: any) => p && p.state === 'COMPLETED' && GW_ID.test(String(p.transactionId)));
    if (j.amount !== amt || !paid.length || paid[0].amount !== amt) {
      await d.rpc('pay_mark', { p_id: row.id, p_status: 'failed', p_payment: null, p_method: null, p_amount_paid: null, p_reason: 'Amount from PhonePe did not match the bill' });
      throw new Fail(409, 'PhonePe shows a different amount for this payment. Check the PhonePe Business Dashboard before giving change or food.');
    }
    await mark(d, row.id, 'paid', String(paid[0].transactionId), methodOf(paid[0].paymentMode), amt, null);
  } else if (state === 'FAILED') {
    await mark(d, row.id, 'failed', null, null, null, 'PhonePe: ' + String(j.errorCode || 'FAILED').slice(0, 60));
  } else {
    return row;                              // PENDING (or anything new): keep waiting, never call it failed
  }
  return (await rowByOrder(d, row.company_id, row.merchant_order_id)) || row;
}

async function act(d: Deps, user: string, b: any) {
  switch (b.action) {
    case 'connect': {
      const company = String(b.company_id || ''), id = String(b.client_id || '').trim(), secret = String(b.client_secret || '').trim();
      const version = Number(b.client_version), mode = b.mode === 'live' ? 'live' : b.mode === 'test' ? 'test' : '';
      const wu = String(b.webhook_username || ''), wp = String(b.webhook_password || '');
      if (!UUID.test(company)) throw new Fail(400, 'Shop is missing.');
      if (!CLIENT_ID.test(id)) throw new Fail(400, 'Copy the Client ID again from PhonePe Business Dashboard → Developer Settings.');
      if (!Number.isInteger(version) || version < 1 || version > 999) throw new Fail(400, 'Client Version is a number, like 1. It is next to the Client ID in PhonePe.');
      if (secret.length < 8 || secret.length > 200 || /\s/.test(secret)) throw new Fail(400, 'Copy the Client Secret again from PhonePe.');
      if (!mode) throw new Fail(400, 'Choose Test (UAT) or Live.');
      if (!/^[A-Za-z0-9._-]{4,64}$/.test(wu)) throw new Fail(400, 'Webhook username: 4 to 64 letters or numbers.');
      if (wp.length < 10 || wp.length > 64 || /\s|:/.test(wp)) throw new Fail(400, 'Webhook password: 10 to 64 characters, no spaces.');
      // Role first, so this cannot be used to test stolen keys.
      if ((await rpc(d, 'pay_role', { p_company: company, p_user: user })) !== 'owner') throw new Fail(403, 'Only the owner can connect PhonePe.');
      const t = await newToken(d, mode, id, version, secret);
      if (!t.token) throw new Fail(400, t.r.status >= 500 ? ppWords(t.r, 'PhonePe could not check these keys. Try again.') : 'PhonePe did not accept these keys. Check the Client ID, Client Version, Client Secret and Test/Live.');
      const saved = await rpc(d, 'pp_save_account', { p_company: company, p_user: user, p_client_id: id, p_client_version: version, p_secret: secret,
        p_mode: mode, p_webhook_hash: await d.sha256hex(wu + ':' + wp) });
      await rpc(d, 'pp_token_save', { p_company: company, p_token: t.token, p_expires_at: new Date(t.expiresMs).toISOString() });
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
      const st = (await rpc(d, 'pp_begin', { p_company: company, p_user: user, p_bill_ref: billRef, p_invoice: invoice, p_amount: amount, p_mode: c.mode, p_expire_seconds: EXPIRE_AFTER })) as { id: string; merchant_order_id: string };
      let r: HttpResult;
      try {
        r = await pg(d, company, c, 'POST', '/checkout/v2/pay', {
          merchantOrderId: st.merchant_order_id, amount, expireAfter: EXPIRE_AFTER,
          paymentFlow: { type: 'PG_CHECKOUT', message: ('Bill ' + (invoice || billRef)).slice(0, 60), merchantUrls: { redirectUrl: REDIRECT_BACK } },
        });
      } catch (e) { await d.rpc('pay_mark', { p_id: st.id, p_status: 'failed', p_payment: null, p_method: null, p_amount_paid: null, p_reason: 'PhonePe not reached' }); throw e; }
      const j = r.json || {}, url = typeof j.redirectUrl === 'string' ? j.redirectUrl : '';
      let host = ''; try { host = new URL(url).hostname; } catch { host = ''; }
      if (r.status !== 200 || !GW_ID.test(String(j.orderId)) || !url.startsWith('https://') || !(host === 'phonepe.com' || host.endsWith('.phonepe.com')) || url.length > 2048) {
        await d.rpc('pay_mark', { p_id: st.id, p_status: 'failed', p_payment: null, p_method: null, p_amount_paid: null, p_reason: ppWords(r, 'Payment page not created').slice(0, 200) });
        throw new Fail(502, ppWords(r, 'PhonePe could not make the payment page. Try again.'));
      }
      const exp = Number(j.expireAt);
      await rpc(d, 'pp_order_created', { p_id: st.id, p_order_id: String(j.orderId), p_url: url, p_expires_at: Number.isFinite(exp) ? new Date(exp).toISOString() : null });
      return view(await rowFor(d, st.id, user));
    }
    case 'status': {
      const id = String(b.id || '');
      if (!UUID.test(id)) throw new Fail(400, 'Payment is missing.');
      return view(await refresh(d, await rowFor(d, id, user), user));
    }
    case 'cancel': {
      // PhonePe has no API to cancel a Standard Checkout order. KIRO checks once more and keeps the payment open
      // until PhonePe says COMPLETED or FAILED (or it expires), so a late payment is never lost.
      const id = String(b.id || '');
      if (!UUID.test(id)) throw new Fail(400, 'Payment is missing.');
      const row = await refresh(d, await rowFor(d, id, user), user);
      return view(row, row.status === 'created' ? { cannot_cancel: true } : {});
    }
    default:
      throw new Fail(400, 'Unknown action.');
  }
}

// PhonePe's server-to-server webhook for one shop: POST ...?webhook=<company id>.
async function webhook(req: Request, d: Deps, company: string): Promise<Response> {
  if (!UUID.test(company)) return reply(404, { error: 'not found' });
  const text = await req.text();
  if (text.length > MAX_WEBHOOK) return reply(413, { error: 'too large' });
  let c: Creds;
  try { c = await credsFor(d, company, null); } catch { return reply(404, { error: 'not found' }); }
  // Authorization = SHA256(username:password) (PhonePe). Accept it bare or after a scheme word, any letter case.
  const got = String(req.headers.get('Authorization') || '').trim().split(/\s+/).pop()!.toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(got) || !sameHex(got, c.webhook_hash)) return reply(401, { error: 'unauthorized' });
  let j: any; try { j = JSON.parse(text); } catch { return reply(400, { error: 'bad json' }); }
  const ev = String((j && j.event) || ''), p = (j && j.payload) || {};
  if (ev !== 'checkout.order.completed' && ev !== 'checkout.order.failed') return reply(200, { ok: true, ignored: true });
  const mo = String(p.merchantOrderId || '');
  if (!/^KIRO[0-9a-f]{32}$/.test(mo)) return reply(200, { ok: true, ignored: true });
  const row = await rowByOrder(d, company, mo);
  if (!row) return reply(200, { ok: true, ignored: true });
  // Verified webhook: confirm with the Order Status API now (not waiting for the schedule), then record.
  try { await refresh(d, row, null, true); } catch { /* recorded or left for the reconcile job; PhonePe gets 200 either way */ }
  return reply(200, { ok: true });
}

// Reconcile job (every minute): PhonePe payments still waiting whose next scheduled check is due.
async function sweep(d: Deps): Promise<Response> {
  const due = ((await rpc(d, 'pp_due', { p_limit: 50 })) as { id: string; company_id: string; provider?: string }[] | null) || [];
  let checked = 0;
  for (const x of due.filter((y) => !y.provider || y.provider === 'phonepe')) {   // Paytm payments are checked by the paytm function
    const rows = (await rpc(d, 'pay_get_server', { p_id: x.id })) as Row[] | null;
    if (rows && rows[0]) { try { await refresh(d, rows[0], null); checked++; } catch { /* next round */ } }
  }
  return reply(200, { ok: true, checked });
}

export async function handle(req: Request, d: Deps): Promise<Response> {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: CORS });
  if (req.method !== 'POST') return reply(405, { error: 'Use POST.' });
  const url = new URL(req.url);
  try {
    if (url.searchParams.has('webhook')) return await webhook(req, d, String(url.searchParams.get('webhook')));
    if (url.searchParams.has('reconcile')) {
      const s = String(req.headers.get('x-kiro-cron') || '');
      if (!d.cronSecret || s.length !== d.cronSecret.length || !sameHex(s, d.cronSecret)) return reply(401, { error: 'unauthorized' });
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
export async function guestCreate(d: Deps, company: string, p: { id: string; merchant_order_id: string }, amount: number, message: string, redirectUrl: string): Promise<{ url: string }> {
  const c = await credsFor(d, company, null);
  let r: HttpResult;
  try {
    r = await pg(d, company, c, 'POST', '/checkout/v2/pay', {
      merchantOrderId: p.merchant_order_id, amount, expireAfter: EXPIRE_AFTER,
      paymentFlow: { type: 'PG_CHECKOUT', message: message.slice(0, 60), merchantUrls: { redirectUrl } },
    });
  } catch (e) { await d.rpc('pay_mark', { p_id: p.id, p_status: 'failed', p_payment: null, p_method: null, p_amount_paid: null, p_reason: 'PhonePe not reached' }); throw e; }
  const j = r.json || {}, url = typeof j.redirectUrl === 'string' ? j.redirectUrl : '';
  let host = ''; try { host = new URL(url).hostname; } catch { host = ''; }
  if (r.status !== 200 || !GW_ID.test(String(j.orderId)) || !url.startsWith('https://') || !(host === 'phonepe.com' || host.endsWith('.phonepe.com')) || url.length > 2048) {
    await d.rpc('pay_mark', { p_id: p.id, p_status: 'failed', p_payment: null, p_method: null, p_amount_paid: null, p_reason: ppWords(r, 'Payment page not created').slice(0, 200) });
    throw new Fail(502, 'The payment page could not be made. Please pay at the counter.');
  }
  const exp = Number(j.expireAt);
  await rpc(d, 'pp_order_created', { p_id: p.id, p_order_id: String(j.orderId), p_url: url, p_expires_at: Number.isFinite(exp) ? new Date(exp).toISOString() : null });
  return { url };
}
export async function guestRefresh(d: Deps, paymentId: string): Promise<void> {
  const rows = (await rpc(d, 'pay_get_server', { p_id: paymentId })) as Row[] | null;
  if (rows && rows[0] && rows[0].provider === 'phonepe') await refresh(d, rows[0], null);
}
export { Fail as PhonePeFail };

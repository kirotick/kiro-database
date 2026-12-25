// KIRO online bill payments through the shop's own Razorpay account.
// This file has no Deno or npm imports so the same code runs in the Edge Function and in local tests.
//
// Safety rules:
//  * Every request must carry a signed-in user's token. The user's role is checked in the database for every action.
//  * The shop's Key Secret is read from Vault for one call and never sent back to the phone.
//  * A bill is "paid" only when Razorpay itself says the link is paid with exactly the bill amount.

export type RpcResult = { data: unknown; error: { message: string } | null };
export type RzResult = { status: number; json: any };
export interface Deps {
  getUserId(token: string): Promise<string | null>;
  rpc(name: string, args: Record<string, unknown>): Promise<RpcResult>;
  razorpay(method: 'GET' | 'POST', path: string, keyId: string, keySecret: string, body?: unknown): Promise<RzResult>;
  now(): number; // ms
  image?(url: string): Promise<string | null>;   // the QR picture as a data: URL (printing on the bill)
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const KEY_ID = /^rzp_(test|live)_[A-Za-z0-9]{8,32}$/;
const KEY_SECRET = /^[A-Za-z0-9]{16,64}$/;
const BILL_REF = /^[A-Za-z0-9_-]{1,64}$/;
const PLINK = /^plink_[A-Za-z0-9]{6,40}$/;
const PAY_ID = /^pay_[A-Za-z0-9]{6,40}$/;
const SHORT_URL = /^https:\/\/[A-Za-z0-9.-]+\/[A-Za-z0-9/_-]{1,80}$/;
const MAX_BODY = 4096;
const LINK_MINUTES = 30; // Razorpay needs at least 15 minutes

export const CORS: Record<string, string> = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
  'Access-Control-Max-Age': '86400',
};

class Fail extends Error {
  status: number;
  constructor(status: number, message: string) { super(message); this.status = status; }
}

function reply(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { ...CORS, 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
}

// Turns a database error like "not_allowed: only the owner can connect Razorpay" into a status and plain words.
function dbFail(e: { message: string }): Fail {
  const m = String(e.message || '');
  const words = m.includes(':') ? m.slice(m.indexOf(':') + 1).trim() : '';
  if (m.startsWith('not_allowed')) return new Fail(403, words || 'You are not allowed to do this.');
  if (m.startsWith('plan_ended')) return new Fail(403, 'This shop’s KIRO plan has ended.');
  if (m.startsWith('invalid_input')) return new Fail(400, words ? words[0].toUpperCase() + words.slice(1) + '.' : 'Something in the request is not right.');
  if (m.startsWith('too_many')) return new Fail(429, 'Too many payment links in 10 minutes. Wait a little and try again.');
  if (m.startsWith('amount_mismatch')) return new Fail(409, 'Razorpay shows a different amount. Check the Razorpay dashboard before giving change or food.');
  return new Fail(500, 'The server had a problem. Try again.');
}

async function rpc(d: Deps, name: string, args: Record<string, unknown>) {
  const r = await d.rpc(name, args);
  if (r.error) throw dbFail(r.error);
  return r.data;
}

function rzWords(r: RzResult, fallback: string): string {
  const desc = r && r.json && r.json.error && typeof r.json.error.description === 'string' ? r.json.error.description.slice(0, 160) : '';
  return desc ? 'Razorpay says: ' + desc : fallback;
}

async function rz(d: Deps, method: 'GET' | 'POST', path: string, k: Keys, body?: unknown): Promise<RzResult> {
  try {
    return await d.razorpay(method, path, k.key_id, k.key_secret, body);
  } catch {
    throw new Fail(502, 'Could not reach Razorpay. Check the internet and try again.');
  }
}

type Keys = { key_id: string; key_secret: string; mode: 'test' | 'live' };
async function keysFor(d: Deps, company: string, user: string): Promise<Keys> {
  const rows = (await rpc(d, 'pay_keys_for', { p_company: company, p_user: user })) as Keys[] | null;
  const k = rows && rows[0];
  if (!k) throw new Fail(409, 'Razorpay is not connected for this shop. The owner connects it in Settings → Business → Online payments.');
  return k;
}

type Row = { id: string; company_id: string; status: string; amount_paise: number; gateway_link_id: string | null; short_url: string | null;
  gateway_payment_id: string | null; method: string | null; mode: string };
async function rowFor(d: Deps, id: string, user: string): Promise<Row> {
  const rows = (await rpc(d, 'pay_get', { p_id: id, p_user: user })) as Row[] | null;
  if (!rows || !rows[0]) throw new Fail(404, 'This payment was not found for your shop.');
  return rows[0];
}

function view(r: Row) {
  return { id: r.id, status: r.status, amount_paise: Number(r.amount_paise), short_url: r.short_url, payment_id: r.gateway_payment_id, method: r.method, mode: r.mode };
}

// Asks Razorpay for the link and records the answer. Never trusts anything from the phone.
async function refresh(d: Deps, row: Row, user: string | null): Promise<Row> {
  if (row.status !== 'created' || !row.gateway_link_id) return row;
  const k = user ? await keysFor(d, row.company_id, user) : await guestKeys(d, row.company_id);
  const r = await rz(d, 'GET', '/v1/payment_links/' + row.gateway_link_id, k);
  if (r.status !== 200 || !r.json) throw new Fail(502, rzWords(r, 'Razorpay did not answer. Try again.'));
  const j = r.json;
  const amt = Number(row.amount_paise);
  if (j.id !== row.gateway_link_id || j.reference_id !== row.id) throw new Fail(502, 'Razorpay sent back a different link. Nothing was recorded.');
  if (j.status === 'paid') {
    const captured = (Array.isArray(j.payments) ? j.payments : []).filter((p: any) => p && p.status === 'captured' && PAY_ID.test(String(p.payment_id)));
    const sum = captured.reduce((s: number, p: any) => s + (Number.isSafeInteger(p.amount) ? p.amount : NaN), 0);
    if (!captured.length) return row; // Razorpay fills the payment list a moment later; ask again
    if (j.amount !== amt || j.amount_paid !== amt || sum !== amt || j.currency !== 'INR' || captured.length !== 1) {
      await d.rpc('pay_mark', { p_id: row.id, p_status: 'failed', p_payment: null, p_method: null, p_amount_paid: null, p_reason: 'Amount from Razorpay did not match the bill' });
      throw new Fail(409, 'Razorpay shows a different amount for this link. Check the Razorpay dashboard before giving change or food.');
    }
    await rpc(d, 'pay_mark', { p_id: row.id, p_status: 'paid', p_payment: captured[0].payment_id, p_method: String(captured[0].method || ''), p_amount_paid: sum, p_reason: null });
  } else if (j.status === 'cancelled' || j.status === 'expired') {
    await rpc(d, 'pay_mark', { p_id: row.id, p_status: j.status, p_payment: null, p_method: null, p_amount_paid: null, p_reason: 'Razorpay: ' + j.status });
  } else {
    return row; // created or partially_paid: still waiting
  }
  return user ? rowFor(d, row.id, user) : serverRow(d, row.id);
}

async function act(d: Deps, user: string, b: any) {
  switch (b.action) {
    case 'connect': {
      const company = String(b.company_id || ''), keyId = String(b.key_id || '').trim(), secret = String(b.key_secret || '').trim();
      if (!UUID.test(company)) throw new Fail(400, 'Shop is missing.');
      if (!KEY_ID.test(keyId)) throw new Fail(400, 'The Key ID starts with rzp_test_ or rzp_live_. Copy it again from Razorpay.');
      if (!KEY_SECRET.test(secret)) throw new Fail(400, 'The Key Secret is letters and numbers only. Copy it again from Razorpay.');
      // Check the role before touching Razorpay, so this can't be used to test stolen keys.
      if ((await rpc(d, 'pay_role', { p_company: company, p_user: user })) !== 'owner') throw new Fail(403, 'Only the owner can connect Razorpay.');
      const r = await rz(d, 'GET', '/v1/payment_links?count=1', { key_id: keyId, key_secret: secret, mode: 'test' });
      if (r.status === 401) throw new Fail(400, 'Razorpay did not accept these keys. Check the Key ID and Key Secret.');
      if (r.status !== 200) throw new Fail(502, rzWords(r, 'Razorpay could not check these keys. Try again.'));
      return await rpc(d, 'pay_save_keys', { p_company: company, p_user: user, p_key_id: keyId, p_secret: secret });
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
      const k = await keysFor(d, company, user);
      const id = (await rpc(d, 'pay_begin', { p_company: company, p_user: user, p_bill_ref: billRef, p_invoice: invoice, p_amount: amount, p_mode: k.mode })) as string;
      const r = await rz(d, 'POST', '/v1/payment_links', k, {
        amount, currency: 'INR', accept_partial: false, reference_id: id,
        description: ('Bill ' + (invoice || billRef)).slice(0, 200),
        expire_by: Math.floor(d.now() / 1000) + LINK_MINUTES * 60,
        reminder_enable: false, notify: { sms: false, email: false },
        notes: { kiro_payment: id, kiro_bill: billRef },
      });
      const j = r.json || {};
      if (r.status !== 200 || !PLINK.test(String(j.id)) || !SHORT_URL.test(String(j.short_url)) || j.amount !== amount) {
        await d.rpc('pay_mark', { p_id: id, p_status: 'failed', p_payment: null, p_method: null, p_amount_paid: null, p_reason: rzWords(r, 'Link not created').slice(0, 200) });
        throw new Fail(502, r.status === 401 ? 'Razorpay no longer accepts this shop’s keys. The owner should connect Razorpay again.' : rzWords(r, 'Razorpay could not make the payment link. Try again.'));
      }
      await rpc(d, 'pay_link_created', { p_id: id, p_link: j.id, p_url: j.short_url });
      return view(await rowFor(d, id, user));
    }
    case 'status': {
      const id = String(b.id || '');
      if (!UUID.test(id)) throw new Fail(400, 'Payment is missing.');
      return view(await refresh(d, await rowFor(d, id, user), user));
    }
    case 'cancel': {
      const id = String(b.id || '');
      if (!UUID.test(id)) throw new Fail(400, 'Payment is missing.');
      const row = await rowFor(d, id, user);
      if (row.status !== 'created' || !row.gateway_link_id) return view(row);
      const k = await keysFor(d, row.company_id, user);
      const r = await rz(d, 'POST', '/v1/payment_links/' + row.gateway_link_id + '/cancel', k, {});
      if (r.status === 200 && r.json && r.json.status === 'cancelled') {
        await rpc(d, 'pay_mark', { p_id: id, p_status: 'cancelled', p_payment: null, p_method: null, p_amount_paid: null, p_reason: 'Cancelled at the counter' });
        return view(await rowFor(d, id, user));
      }
      // Could not cancel: most often the customer has just paid. Ask Razorpay what really happened.
      return view(await refresh(d, row, user));
    }
    case 'bill_qr': {
      const company = String(b.company_id || ''), billRef = String(b.bill_ref || ''), amount = b.amount_paise;
      if (!UUID.test(company)) throw new Fail(400, 'Shop is missing.');
      if (!BILL_REF.test(billRef)) throw new Fail(400, 'Bill is missing.');
      if (!Number.isSafeInteger(amount) || amount < 100 || amount > 50000000) throw new Fail(400, 'A bill QR must be between ₹1 and ₹5,00,000.');
      const k = await qrKeys(d, company, user);
      const st = (await rpc(d, 'bq_begin', { p_company: company, p_user: user, p_bill_ref: billRef, p_invoice: b.invoice_no == null ? null : String(b.invoice_no).slice(0, 40),
        p_table: String(b.table || '').slice(0, 40), p_captain_id: b.captain_id == null ? null : String(b.captain_id).slice(0, 64),
        p_captain_name: String(b.captain_name || '').slice(0, 60), p_amount: amount, p_mode: k.mode })) as any;
      if (st.reuse) return { ...st.qr, imageData: st.qr.imageUrl && d.image ? await safeImage(d, st.qr.imageUrl) : null };
      if (st.close_old) { try { await rz(d, 'POST', '/v1/payments/qr_codes/' + encodeURIComponent(st.close_old) + '/close', k, {}); } catch { /* closed in KIRO already */ } }
      const r = await rz(d, 'POST', '/v1/payments/qr_codes', k, {
        type: 'upi_qr', name: ('Bill ' + (b.invoice_no || billRef)).slice(0, 60), usage: 'multiple_use', fixed_amount: false,
        description: ('Bill ' + (b.invoice_no || billRef) + (b.table ? ' · ' + String(b.table).slice(0, 40) : '')).slice(0, 200),
        notes: { kiro_bill_qr: st.id, kiro_bill: billRef },
      });
      const j = r.json || {};
      if (r.status !== 200 || !QR_ID.test(String(j.id)) || j.fixed_amount !== false || !SHORT_URL.test(String(j.image_url))) {
        await d.rpc('bq_failed', { p_id: st.id, p_reason: rzWords(r, 'QR not created').slice(0, 200) });
        throw new Fail(502, r.status === 401 ? 'Razorpay no longer accepts this shop’s keys. The owner should connect Razorpay again.'
          : /not enabled|not activated|feature/i.test(rzWords(r, '')) ? 'UPI QR codes are not switched on for this Razorpay account. Ask Razorpay Support to enable QR Codes.'
          : rzWords(r, 'Razorpay could not make the bill QR. Try again.'));
      }
      const qr = (await rpc(d, 'bq_created', { p_id: st.id, p_qr: j.id, p_image: j.image_url })) as any;
      return { ...qr, imageData: d.image ? await safeImage(d, j.image_url) : null };
    }
    case 'bill_qr_status': {
      const id = String(b.id || '');
      if (!UUID.test(id)) throw new Fail(400, 'Bill QR is missing.');
      const q = await qrFor(d, id, user);
      return (await checkQr(d, q, user, !!b.force)) || q;
    }
    case 'bill_qr_monitor': {
      const company = String(b.company_id || '');
      if (!UUID.test(company)) throw new Fail(400, 'Shop is missing.');
      let m = (await rpc(d, 'bq_monitor', { p_company: company, p_user: user })) as any;
      // Ask Razorpay about up to 8 waiting QRs whose turn has come (the schedule is kept per QR in the database).
      const waiting = (m.qrs || []).filter((q: any) => q.status === 'open' || q.status === 'partly_paid').slice(0, 8);
      let changed = false;
      for (const q of waiting) { try { const r2 = await checkQr(d, await qrFor(d, q.id, user), user, false); if (r2) changed = true; } catch { /* next round */ } }
      if (changed) m = await rpc(d, 'bq_monitor', { p_company: company, p_user: user });
      return m;
    }
    case 'bill_qr_close': {
      const id = String(b.id || ''), reason = String(b.reason || '').trim();
      if (!UUID.test(id)) throw new Fail(400, 'Bill QR is missing.');
      const q = (await rpc(d, 'bq_close', { p_id: id, p_user: user, p_reason: reason })) as any;
      if (q.gateway_qr_id) {
        const k = await qrKeys(d, (await qrFor(d, id, user)).company_id, user);
        try { await rz(d, 'POST', '/v1/payments/qr_codes/' + encodeURIComponent(q.gateway_qr_id) + '/close', k, {}); } catch { /* closed in KIRO; Razorpay may still show it */ }
      }
      return q;
    }
    default:
      throw new Fail(400, 'Unknown action.');
  }
}

export async function handle(req: Request, d: Deps): Promise<Response> {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: CORS });
  if (req.method !== 'POST') return reply(405, { error: 'Use POST.' });
  try {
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

// ---------- Bill QR with tips (0021) ----------
const QR_ID = /^qr_[A-Za-z0-9]{6,40}$/;
async function qrKeys(d: Deps, company: string, user: string): Promise<Keys> {
  const rows = (await rpc(d, 'bq_keys_for', { p_company: company, p_user: user })) as Keys[] | null;
  const k = rows && rows[0];
  if (!k) throw new Fail(409, 'Razorpay is not connected for this shop. The owner connects it in Settings → Business → Online payments.');
  return k;
}
async function safeImage(d: Deps, url: string): Promise<string | null> {
  try { const x = d.image ? await d.image(url) : null; return x && /^data:image\/(png|jpeg|svg\+xml);base64,[A-Za-z0-9+/=]+$/.test(x) && x.length < 800000 ? x : null; } catch { return null; }
}
async function qrFor(d: Deps, id: string, user: string): Promise<any> {
  const q = await rpc(d, 'bq_get', { p_id: id, p_user: user });
  if (!q) throw new Fail(404, 'This bill QR was not found for your shop.');
  return q;
}
// Ask Razorpay for the QR's payments (only when its turn has come, or forced) and record each captured one once.
// When the bill is paid the QR is closed at Razorpay, so it takes no more money.
async function checkQr(d: Deps, q: any, user: string, force: boolean): Promise<any | null> {
  if (!(q.status === 'open' || q.status === 'partly_paid') || !q.gateway_qr_id) return null;
  if (!force && !(await rpc(d, 'bq_take_check', { p_id: q.id }))) return null;
  const k = await qrKeys(d, q.company_id, user);
  const r = await rz(d, 'GET', '/v1/payments/qr_codes/' + encodeURIComponent(q.gateway_qr_id) + '/payments?count=100', k);
  if (r.status !== 200 || !r.json || !Array.isArray(r.json.items)) return null;
  let last: any = null;
  for (const p of r.json.items) {
    if (!p || p.status !== 'captured' || !PAY_ID.test(String(p.id)) || !Number.isSafeInteger(p.amount) || p.amount <= 0 || (p.currency && p.currency !== 'INR')) continue;
    last = await rpc(d, 'bq_credit', { p_id: q.id, p_payment: p.id, p_amount: p.amount, p_method: String(p.method || 'upi').slice(0, 20),
      p_paid_at: Number.isFinite(p.created_at) ? new Date(p.created_at * 1000).toISOString() : null });
  }
  if (last && last.qr && last.qr.status === 'paid') {
    try { await rz(d, 'POST', '/v1/payments/qr_codes/' + encodeURIComponent(q.gateway_qr_id) + '/close', k, {}); } catch { /* the next check closes it */ }
  }
  return last ? last.qr : null;
}
// ---------- Table QR guests (0020): called only by the server's "table" function, never by a phone ----------
// The shop's keys come from qr_keys_for (server only); the payment row was made by qr_pay_begin for the guest order.
async function guestKeys(d: Deps, company: string): Promise<Keys> {
  const rows = (await rpc(d, 'qr_keys_for', { p_company: company })) as (Keys & { provider: string })[] | null;
  const k = (rows || []).filter((x) => x.provider === 'razorpay')[0];
  if (!k) throw new Fail(409, 'Online payment is not set up for this shop.');
  return k;
}
async function serverRow(d: Deps, id: string): Promise<Row> {
  const rows = (await rpc(d, 'pay_get_server', { p_id: id })) as Row[] | null;
  if (!rows || !rows[0]) throw new Fail(404, 'This payment was not found.');
  return rows[0];
}
export async function guestCreate(d: Deps, company: string, paymentId: string, amount: number, description: string, callbackUrl: string): Promise<{ url: string }> {
  const k = await guestKeys(d, company);
  const r = await rz(d, 'POST', '/v1/payment_links', k, {
    amount, currency: 'INR', accept_partial: false, reference_id: paymentId, description: description.slice(0, 200),
    expire_by: Math.floor(d.now() / 1000) + LINK_MINUTES * 60, reminder_enable: false, notify: { sms: false, email: false },
    callback_url: callbackUrl, callback_method: 'get', notes: { kiro_payment: paymentId, kiro_qr: '1' },
  });
  const j = r.json || {};
  if (r.status !== 200 || !PLINK.test(String(j.id)) || !SHORT_URL.test(String(j.short_url)) || j.amount !== amount) {
    await d.rpc('pay_mark', { p_id: paymentId, p_status: 'failed', p_payment: null, p_method: null, p_amount_paid: null, p_reason: rzWords(r, 'Link not created').slice(0, 200) });
    throw new Fail(502, 'The payment page could not be made. Please pay at the counter.');
  }
  await rpc(d, 'pay_link_created', { p_id: paymentId, p_link: j.id, p_url: j.short_url });
  return { url: j.short_url };
}
export async function guestRefresh(d: Deps, paymentId: string): Promise<void> {
  const row = await serverRow(d, paymentId);
  if ((row as any).provider && (row as any).provider !== 'razorpay') return;
  await refresh(d, row, null);
}
export { Fail as RazorpayFail };

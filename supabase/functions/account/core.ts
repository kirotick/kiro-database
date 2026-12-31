// KIRO "account" function (owner decisions 28 Dec 2026; database 0026):
//   mobile_login  sign in with a mobile number + password. The server finds the account's email by the number (never
//                 shown), signs in with the password and hands back the session. 5 wrong tries lock the number 15 min.
//   pay_start     the new owner pays KIRO: Rs 14,999 + 18% GST, as a Razorpay payment link on KIRO's own account.
//   pay_check     "I have paid": asks Razorpay itself. The shop opens only when Razorpay says the link is paid with
//                 exactly the amount, by one captured payment.
//   webhook       Razorpay calls this (signed with KIRO's webhook secret) when a link is paid; checked the same way.
// JWT verification is OFF (mobile_login is the sign-in itself, the webhook comes from Razorpay); pay_start and
// pay_check check the person's own sign-in token here. KIRO's Razorpay keys are server secrets, never in the app.
// No Deno or npm imports here, so the same code runs in the Edge Function and in local tests.

export type RpcResult = { data: unknown; error: { message: string } | null };
export interface Deps {
  rpc(name: string, args: Record<string, unknown>): Promise<RpcResult>;                 // service role
  getUserId(token: string): Promise<string | null>;
  passwordSignIn(email: string, password: string): Promise<{ access_token: string; refresh_token: string } | null>;
  razorpay(method: 'GET' | 'POST', path: string, body?: unknown): Promise<{ status: number; json: any }>;
  env(name: string): string | undefined;
  now(): number;
}
export const CORS: Record<string, string> = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
  'Access-Control-Max-Age': '86400',
};
const MAX_BODY = 64000;
const PLINK = /^plink_[A-Za-z0-9]{6,40}$/;
const PAY_ID = /^pay_[A-Za-z0-9]{6,40}$/;
const SHORT_URL = /^https:\/\/(rzp\.io|[a-z0-9-]+\.razorpay\.com)\/[A-Za-z0-9/_\-.?=&]+$/;
export const CALLBACK = 'https://www.kirobill.com/app/?kiropay=done';
const WRONG = 'The mobile number or password is wrong.';

function reply(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { ...CORS, 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
}
function keysOn(d: Deps) { return !!(d.env('KIRO_RAZORPAY_KEY_ID') && d.env('KIRO_RAZORPAY_KEY_SECRET')); }
function hex(buf: ArrayBuffer) { return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join(''); }
export async function hmacHex(secret: string, text: string): Promise<string> {
  const k = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', k, new TextEncoder().encode(text)));
}
function sameText(a: string, b: string) { if (a.length !== b.length) return false; let x = 0; for (let i = 0; i < a.length; i++) x |= a.charCodeAt(i) ^ b.charCodeAt(i); return x === 0; }

// Ask Razorpay about one of KIRO's links and, if it is truly paid with exactly the amount, open the shop.
async function settle(d: Deps, row: any): Promise<{ status: string; period_end?: string }> {
  if (!row || !row.id) return { status: 'none' };
  if (row.status === 'paid') return { status: 'paid', period_end: row.period_end };
  if (row.status !== 'created' || !PLINK.test(String(row.link_id || ''))) return { status: row.status || 'none' };
  const r = await d.razorpay('GET', '/v1/payment_links/' + row.link_id);
  const j = r.json || {};
  if (r.status !== 200 || j.id !== row.link_id) throw new Error('razorpay_unreachable');
  if (j.status !== 'paid') return { status: j.status === 'expired' || j.status === 'cancelled' ? 'expired' : 'waiting' };
  const captured = (Array.isArray(j.payments) ? j.payments : []).filter((p: any) => p && p.status === 'captured');
  const amt = Number(row.amount_paise);
  const one = captured.length === 1 ? captured[0] : null;
  const amount = one && j.amount === amt && j.amount_paid === amt && j.currency === 'INR' && Number(one.amount) === amt ? amt : (Number(j.amount_paid) || -1);
  const m = await d.rpc('kiro_pay_mark_paid', { p_id: row.id, p_payment: one && PAY_ID.test(String(one.payment_id)) ? one.payment_id : 'pay_unknown0', p_amount: amount, p_method: String((one && one.method) || '') });
  if (m.error) throw new Error(m.error.message);
  const res: any = m.data || {};
  if (!res.ok) return { status: 'amount_wrong' };
  return { status: 'paid', period_end: res.period_end };
}

export async function handle(req: Request, d: Deps): Promise<Response> {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: CORS });
  if (req.method !== 'POST') return reply(405, { error: 'Use POST.' });
  try {
    const text = await req.text();
    if (text.length > MAX_BODY) return reply(413, { error: 'Request too large.' });

    // ---------- Razorpay webhook ----------
    const sig = req.headers.get('x-razorpay-signature');
    if (sig !== null) {
      const secret = d.env('KIRO_RAZORPAY_WEBHOOK_SECRET');
      if (!secret || !keysOn(d)) return reply(503, { error: 'not configured' });
      if (!sameText(String(sig).toLowerCase(), await hmacHex(secret, text))) return reply(401, { error: 'bad signature' });
      let ev: any; try { ev = JSON.parse(text); } catch { return reply(400, { error: 'bad body' }); }
      const link = ev && ev.payload && ev.payload.payment_link && ev.payload.payment_link.entity && ev.payload.payment_link.entity.id;
      if (!ev || ev.event !== 'payment_link.paid' || !PLINK.test(String(link || ''))) return reply(200, { ok: true, ignored: true });
      const row = await d.rpc('kiro_pay_by_link', { p_link: link });
      if (row.error) return reply(500, { error: 'server' });
      if (!row.data) return reply(200, { ok: true, ignored: true });   // a link that is not KIRO's own plan payment
      const s = await settle(d, row.data);   // the body is never trusted: Razorpay is asked again
      return reply(200, { ok: true, status: s.status });
    }

    let b: any; try { b = JSON.parse(text); } catch { return reply(400, { error: 'Request is not valid.' }); }
    if (!b || typeof b !== 'object' || Array.isArray(b)) return reply(400, { error: 'Request is not valid.' });

    // ---------- mobile number + password ----------
    if (b.action === 'mobile_login') {
      const mobile = String(b.mobile || '').replace(/[^0-9]/g, '').slice(-10), pw = String(b.password || '');
      if (!/^[6-9][0-9]{9}$/.test(mobile)) return reply(400, { error: 'Type your 10-digit mobile number.' });
      if (!pw || pw.length > 72) return reply(400, { error: 'Type your password.' });
      const l = await d.rpc('mobile_login_lookup', { p_mobile: mobile });
      if (l.error) return reply(500, { error: 'The server had a problem. Try again.' });
      const r: any = l.data || {};
      if (r.reason === 'locked') return reply(423, { error: 'Too many wrong tries for this number. Wait 15 minutes, or use Forgot password.' });
      if (!r.ok) return reply(401, { error: WRONG });
      const s = await d.passwordSignIn(String(r.email), pw);
      await d.rpc('mobile_login_result', { p_mobile: mobile, p_ok: !!s });
      if (!s) return reply(401, { error: WRONG + (r.tries_left <= 3 ? ' ' + (r.tries_left - 1) + ' tries left.' : '') });
      return reply(200, { ok: true, access_token: s.access_token, refresh_token: s.refresh_token });
    }

    // ---------- paying KIRO (the owner's own sign-in) ----------
    if (b.action === 'pay_start' || b.action === 'pay_check') {
      const auth = req.headers.get('authorization') || '';
      const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
      const user = token ? await d.getUserId(token) : null;
      if (!user) return reply(401, { error: 'Log in again, then pay.' });
      if (!keysOn(d)) return reply(503, { error: 'Payments to KIRO are not switched on yet. Try again later.' });
      if (b.action === 'pay_check') {
        const row = await d.rpc('kiro_pay_latest', { p_user: user });
        if (row.error) return reply(500, { error: 'The server had a problem. Try again.' });
        const s = await settle(d, row.data);
        return reply(200, s);
      }
      // Founder switch (0034): when Razorpay payments to KIRO are off, no new payment link is made. A payment already
      // made is still checked above (pay_check). If the switch is not on the server yet, payments stay on.
      const open = await d.rpc('kiro_pay_open', {});
      if (!open.error && open.data === false) return reply(503, { error: 'Paying KIRO online is paused right now. Call or WhatsApp the KIRO team to pay, and your plan is switched on by hand.' });
      const st = await d.rpc('kiro_pay_begin', { p_user: user });
      if (st.error) {
        const m = st.error.message;
        if (/already paid/.test(m)) return reply(409, { error: 'This shop is already paid.' });
        if (/not_allowed/.test(m)) return reply(403, { error: 'Only the shop owner can pay.' });
        return reply(500, { error: 'The server had a problem. Try again.' });
      }
      const p: any = st.data;
      if (p.reused && p.short_url) return reply(200, { short_url: p.short_url, amount_paise: p.amount_paise });
      const amount = Number(p.amount_paise);
      if (!Number.isSafeInteger(amount) || amount !== Number(p.base_paise) + Number(p.gst_paise)) return reply(500, { error: 'The server had a problem. Try again.' });
      const body: any = {
        amount, currency: 'INR', accept_partial: false, reference_id: p.id,
        description: ('KIRO yearly plan, 1 outlet: Rs 14,999 + 18% GST. ' + String(p.shop || '') + ' ' + String(p.shop_no || '')).slice(0, 200),
        customer: { name: String(p.name || '').slice(0, 40), email: String(p.email || ''), contact: p.mobile ? '+91' + p.mobile : undefined },
        notify: { sms: false, email: false }, reminder_enable: false,
        notes: { company_id: String(p.company_id), shop_no: String(p.shop_no || ''), kiro: 'plan' },
        callback_url: CALLBACK, callback_method: 'get',
        expire_by: Math.floor(d.now() / 1000) + 40 * 60,
      };
      const r = await d.razorpay('POST', '/v1/payment_links', body);
      const j = r.json || {};
      if (r.status !== 200 || !PLINK.test(String(j.id)) || !SHORT_URL.test(String(j.short_url)) || j.amount !== amount || j.currency !== 'INR') {
        await d.rpc('kiro_pay_failed', { p_id: p.id, p_note: 'Razorpay ' + r.status + ': ' + String((j.error && j.error.description) || '').slice(0, 200) });
        return reply(502, { error: 'Razorpay did not answer. Try again in a minute.' });
      }
      await d.rpc('kiro_pay_set_link', { p_id: p.id, p_link: j.id, p_url: j.short_url });
      return reply(200, { short_url: j.short_url, amount_paise: amount });
    }
    return reply(400, { error: 'Request is not valid.' });
  } catch (e) {
    return reply(/razorpay_unreachable/.test(String(e)) ? 502 : 500, { error: /razorpay_unreachable/.test(String(e)) ? 'Could not reach Razorpay. Try again in a minute.' : 'The server had a problem. Try again.' });
  }
}

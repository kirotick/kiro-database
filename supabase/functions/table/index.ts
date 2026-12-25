// Supabase Edge Function "table": table QR ordering for customers (see core.ts and migration 0020).
// Deploy with JWT verification OFF: customers do not sign in. Everything is checked here and in the database.
// It reuses the PhonePe, Paytm and Razorpay functions' own code for guest payments (their guestCreate / guestRefresh),
// so payment rules (amount checks, signatures, PhonePe's status schedule) are the same as at the counter.
// SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY are set by Supabase inside every Edge Function and never leave the server.
import { createClient } from 'npm:@supabase/supabase-js@2.45.4';
import { handle } from './core.ts';
import * as PhonePe from '../phonepe/core.ts';
import * as Paytm from '../paytm/core.ts';
import * as Razorpay from '../razorpay/core.ts';

const URL_ = Deno.env.get('SUPABASE_URL')!;
const admin = createClient(URL_, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!, { auth: { persistSession: false, autoRefreshToken: false } });
const SITE = 'https://www.kirobill.com';

async function rpc(name: string, args: Record<string, unknown>) {
  const { data, error } = await admin.rpc(name, args);
  return { data, error: error ? { message: error.message } : null };
}
async function sha256hex(text: string) {
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)));
  return Array.from(h, (b) => b.toString(16).padStart(2, '0')).join('');
}
const noUser = async () => null;

const phonepeDeps: PhonePe.Deps = {
  getUserId: noUser, rpc,
  async http(method, url, headers, body) {
    const res = await fetch(url, { method, headers, body: method === 'POST' ? body : undefined, signal: AbortSignal.timeout(15000) });
    let json: unknown = null; try { json = await res.json(); } catch { json = null; }
    return { status: res.status, json };
  },
  sha256hex, now: () => Date.now(), functionUrl: URL_ + '/functions/v1/phonepe', cronSecret: '',
};
const paytmDeps: Paytm.Deps = {
  getUserId: noUser, rpc,
  async http(url, body) {
    const res = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body, signal: AbortSignal.timeout(15000) });
    return { status: res.status, text: await res.text() };
  },
  now: () => Date.now(), functionUrl: URL_ + '/functions/v1/paytm', cronSecret: '',
};
function basic(id: string, secret: string) {
  const bytes = new TextEncoder().encode(id + ':' + secret); let s = '';
  bytes.forEach((b) => { s += String.fromCharCode(b); });
  return 'Basic ' + btoa(s);
}
const razorpayDeps: Razorpay.Deps = {
  getUserId: noUser, rpc,
  async razorpay(method, path, keyId, keySecret, body) {
    const res = await fetch('https://api.razorpay.com' + path, { method, headers: { Authorization: basic(keyId, keySecret), 'Content-Type': 'application/json' },
      body: method === 'POST' ? JSON.stringify(body ?? {}) : undefined, signal: AbortSignal.timeout(15000) });
    let json: unknown = null; try { json = await res.json(); } catch { json = null; }
    return { status: res.status, json };
  },
  now: () => Date.now(),
};

Deno.serve((req) => handle(req, {
  rpc, sha256hex, siteUrl: SITE,
  async createPay(provider, x) {
    if (provider === 'phonepe') return PhonePe.guestCreate(phonepeDeps, x.company, { id: x.paymentId, merchant_order_id: x.merchantOrderId! }, x.amount, x.label, x.returnUrl);
    if (provider === 'paytm') return Paytm.guestCreate(paytmDeps, x.company, { id: x.paymentId, merchant_order_id: x.merchantOrderId! }, x.amount, x.label);
    return Razorpay.guestCreate(razorpayDeps, x.company, x.paymentId, x.amount, x.label, x.returnUrl);
  },
  async refreshPay(provider, paymentId) {
    if (provider === 'phonepe') return PhonePe.guestRefresh(phonepeDeps, paymentId);
    if (provider === 'paytm') return Paytm.guestRefresh(paytmDeps, paymentId);
    return Razorpay.guestRefresh(razorpayDeps, paymentId);
  },
}));

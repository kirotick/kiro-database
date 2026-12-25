// Supabase Edge Function "razorpay": wires core.ts to Supabase and Razorpay.
// SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY are set by Supabase itself inside every Edge Function;
// they never leave the server. Each shop's Razorpay Key Secret comes from Vault, one call at a time.
import { createClient } from 'npm:@supabase/supabase-js@2.45.4';
import { handle } from './core.ts';

const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!, {
  auth: { persistSession: false, autoRefreshToken: false },
});

function basic(id: string, secret: string) {
  const bytes = new TextEncoder().encode(id + ':' + secret);
  let s = '';
  bytes.forEach((b) => { s += String.fromCharCode(b); });
  return 'Basic ' + btoa(s);
}

Deno.serve((req) => handle(req, {
  async getUserId(token) {
    const { data, error } = await admin.auth.getUser(token);
    return error || !data.user ? null : data.user.id;
  },
  async rpc(name, args) {
    const { data, error } = await admin.rpc(name, args);
    return { data, error: error ? { message: error.message } : null };
  },
  async razorpay(method, path, keyId, keySecret, body) {
    const res = await fetch('https://api.razorpay.com' + path, {
      method,
      headers: { Authorization: basic(keyId, keySecret), 'Content-Type': 'application/json' },
      body: method === 'POST' ? JSON.stringify(body ?? {}) : undefined,
      signal: AbortSignal.timeout(15000),
    });
    let json: unknown = null;
    try { json = await res.json(); } catch { json = null; }
    return { status: res.status, json };
  },
  now: () => Date.now(),
  // The bill QR picture from Razorpay's image link, as a data: URL for printing (at most 500 KB, images only).
  async image(url) {
    if (!/^https:\/\/[A-Za-z0-9.-]+\//.test(url)) return null;
    const res = await fetch(url, { redirect: 'follow', signal: AbortSignal.timeout(10000) });
    const type = (res.headers.get('content-type') || '').split(';')[0].trim();
    if (!res.ok || !/^image\/(png|jpeg|svg\+xml)$/.test(type)) return null;
    const buf = new Uint8Array(await res.arrayBuffer());
    if (buf.length > 500000) return null;
    let s = ''; for (let i = 0; i < buf.length; i += 0x8000) s += String.fromCharCode(...buf.subarray(i, i + 0x8000));
    return 'data:' + type + ';base64,' + btoa(s);
  },
}));

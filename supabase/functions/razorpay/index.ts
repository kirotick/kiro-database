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
}));

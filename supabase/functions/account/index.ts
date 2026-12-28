// Supabase Edge Function "account": mobile sign-in and paying KIRO (see core.ts). JWT verification OFF.
// SUPABASE_URL, SUPABASE_ANON_KEY and SUPABASE_SERVICE_ROLE_KEY are set by Supabase inside every Edge Function.
// KIRO_RAZORPAY_KEY_ID, KIRO_RAZORPAY_KEY_SECRET and KIRO_RAZORPAY_WEBHOOK_SECRET are Edge Function secrets the owner
// adds in Supabase (Edge Functions > Secrets). They never leave the server.
import { createClient } from 'npm:@supabase/supabase-js@2.45.4';
import { handle } from './core.ts';

const URL_ = Deno.env.get('SUPABASE_URL')!;
const admin = createClient(URL_, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!, { auth: { persistSession: false, autoRefreshToken: false } });

function basic(id: string, secret: string) {
  const bytes = new TextEncoder().encode(id + ':' + secret);
  let s = ''; bytes.forEach((b) => { s += String.fromCharCode(b); });
  return 'Basic ' + btoa(s);
}

Deno.serve((req) => handle(req, {
  async rpc(name, args) {
    const { data, error } = await admin.rpc(name, args);
    return { data, error: error ? { message: error.message } : null };
  },
  async getUserId(token) {
    const { data, error } = await admin.auth.getUser(token);
    return error || !data.user ? null : data.user.id;
  },
  async passwordSignIn(email, password) {
    // A fresh client each time, so one person's session is never kept on the server.
    const c = createClient(URL_, Deno.env.get('SUPABASE_ANON_KEY')!, { auth: { persistSession: false, autoRefreshToken: false } });
    const { data, error } = await c.auth.signInWithPassword({ email, password });
    if (error || !data.session) return null;
    return { access_token: data.session.access_token, refresh_token: data.session.refresh_token };
  },
  async razorpay(method, path, body) {
    const res = await fetch('https://api.razorpay.com' + path, {
      method,
      headers: { Authorization: basic(Deno.env.get('KIRO_RAZORPAY_KEY_ID')!, Deno.env.get('KIRO_RAZORPAY_KEY_SECRET')!), 'Content-Type': 'application/json' },
      body: method === 'POST' ? JSON.stringify(body ?? {}) : undefined,
      signal: AbortSignal.timeout(15000),
    });
    let json: unknown = null;
    try { json = await res.json(); } catch { json = null; }
    return { status: res.status, json };
  },
  env: (n) => Deno.env.get(n),
  now: () => Date.now(),
}));

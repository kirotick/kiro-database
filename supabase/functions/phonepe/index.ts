// Supabase Edge Function "phonepe": wires core.ts to Supabase and PhonePe.
// Deploy with JWT verification OFF (PhonePe's webhook carries no Supabase token); core.ts checks the user's token itself
// for every app action, the SHA256(username:password) header for webhooks, and x-kiro-cron for the reconcile job.
// SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY are set by Supabase inside every Edge Function and never leave the server.
// PHONEPE_CRON_SECRET (optional) is set in Supabase → Edge Functions → Secrets for the every-minute reconcile job.
import { createClient } from 'npm:@supabase/supabase-js@2.45.4';
import { handle } from './core.ts';

const URL_ = Deno.env.get('SUPABASE_URL')!;
const admin = createClient(URL_, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!, { auth: { persistSession: false, autoRefreshToken: false } });

Deno.serve((req) => handle(req, {
  async getUserId(token) { const { data, error } = await admin.auth.getUser(token); return error || !data.user ? null : data.user.id; },
  async rpc(name, args) { const { data, error } = await admin.rpc(name, args); return { data, error: error ? { message: error.message } : null }; },
  async http(method, url, headers, body) {
    const res = await fetch(url, { method, headers, body: method === 'POST' ? body : undefined, signal: AbortSignal.timeout(15000) });
    let json: unknown = null; try { json = await res.json(); } catch { json = null; }
    return { status: res.status, json };
  },
  async sha256hex(text) {
    const h = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)));
    return Array.from(h, (b) => b.toString(16).padStart(2, '0')).join('');
  },
  now: () => Date.now(),
  functionUrl: URL_ + '/functions/v1/phonepe',
  cronSecret: Deno.env.get('PHONEPE_CRON_SECRET') || '',
}));

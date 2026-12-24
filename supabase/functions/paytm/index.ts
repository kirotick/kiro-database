// Supabase Edge Function "paytm": wires core.ts to Supabase and Paytm.
// Deploy with JWT verification OFF (Paytm's webhook carries no Supabase token); core.ts checks the user's token for app
// actions, Paytm's checksum for webhooks, and x-kiro-cron for the reconcile job.
// SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY are set by Supabase inside every Edge Function and never leave the server.
import { createClient } from 'npm:@supabase/supabase-js@2.45.4';
import { handle } from './core.ts';

const URL_ = Deno.env.get('SUPABASE_URL')!;
const admin = createClient(URL_, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!, { auth: { persistSession: false, autoRefreshToken: false } });

Deno.serve((req) => handle(req, {
  async getUserId(token) { const { data, error } = await admin.auth.getUser(token); return error || !data.user ? null : data.user.id; },
  async rpc(name, args) { const { data, error } = await admin.rpc(name, args); return { data, error: error ? { message: error.message } : null }; },
  async http(url, body) {
    const res = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body, signal: AbortSignal.timeout(15000) });
    return { status: res.status, text: await res.text() };
  },
  now: () => Date.now(),
  functionUrl: URL_ + '/functions/v1/paytm',
  cronSecret: Deno.env.get('PHONEPE_CRON_SECRET') || '',
}));

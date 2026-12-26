// Supabase Edge Function "team": founder portal → add someone to the KIRO team with a setup code (see core.ts).
// JWT verification ON: only signed-in callers reach it; core.ts then checks the caller is the founder at aal2.
// SUPABASE_URL, SUPABASE_ANON_KEY and SUPABASE_SERVICE_ROLE_KEY are set by Supabase inside every Edge Function
// and never leave the server.
import { createClient } from 'npm:@supabase/supabase-js@2.45.4';
import { handle } from './core.ts';

const URL_ = Deno.env.get('SUPABASE_URL')!, ANON = Deno.env.get('SUPABASE_ANON_KEY')!;
const admin = createClient(URL_, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!, { auth: { persistSession: false, autoRefreshToken: false } });

function randomPassword(): string {
  const b = crypto.getRandomValues(new Uint8Array(32));
  return btoa(String.fromCharCode(...b));
}

Deno.serve((req) => handle(req, {
  async callerRpc(token, name, args) {
    const c = createClient(URL_, ANON, { auth: { persistSession: false, autoRefreshToken: false }, global: { headers: { Authorization: 'Bearer ' + token } } });
    const { data, error } = await c.rpc(name, args);
    return { data, error: error ? { message: error.message } : null };
  },
  async createLogin(email) {
    const { data, error } = await admin.auth.admin.createUser({ email, password: randomPassword(), email_confirm: true });
    if (!error) return { id: data.user ? data.user.id : null, exists: false, error: null };
    if (/already|registered|exists/i.test(error.message)) return { id: null, exists: true, error: null };
    return { id: null, exists: false, error: error.message };
  },
  async deleteLogin(id) { await admin.auth.admin.deleteUser(id); },
  async createLoginWithPassword(email, password) {
    const { data, error } = await admin.auth.admin.createUser({ email, password, email_confirm: true });
    if (!error) return { id: data.user ? data.user.id : null, exists: false, error: null };
    if (/already|registered|exists/i.test(error.message)) return { id: null, exists: true, error: null };
    return { id: null, exists: false, error: error.message };
  },
  async setPassword(id, password) {
    const { error } = await admin.auth.admin.updateUserById(id, { password });
    return error ? error.message : null;
  },
  async serviceRpc(name, args) {
    const { data, error } = await admin.rpc(name, args);
    return { data, error: error ? { message: error.message } : null };
  },
  randomInt(max) {
    // rejection sampling: no bias towards small numbers
    const lim = Math.floor(4294967296 / max) * max, b = new Uint32Array(1);
    for (;;) { crypto.getRandomValues(b); if (b[0] < lim) return b[0] % max; }
  },
  async setupCode(email) {
    const { data, error } = await admin.auth.admin.generateLink({ type: 'recovery', email });
    return error || !data || !data.properties ? null : (data.properties.email_otp || null);
  },
}));

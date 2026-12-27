// Supabase Edge Function "staff": staff sign-in with username + passcode (see core.ts). JWT verification OFF: this
// is the sign-in itself. SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY are set by Supabase inside every Edge Function
// and never leave the server.
import { createClient } from 'npm:@supabase/supabase-js@2.45.4';
import { handle } from './core.ts';

const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!, { auth: { persistSession: false, autoRefreshToken: false } });
function randomPassword(): string { const b = crypto.getRandomValues(new Uint8Array(32)); return btoa(String.fromCharCode(...b)); }

Deno.serve((req) => handle(req, {
  async serviceRpc(name, args) {
    const { data, error } = await admin.rpc(name, args);
    return { data, error: error ? { message: error.message } : null };
  },
  async createLogin(email) {
    const { data, error } = await admin.auth.admin.createUser({ email, password: randomPassword(), email_confirm: true });
    if (!error) return { id: data.user ? data.user.id : null, exists: false, error: null };
    if (/already|registered|exists/i.test(error.message)) return { id: null, exists: true, error: null };
    return { id: null, exists: false, error: error.message };
  },
  async findLogin(email) {
    // Only reached when the account exists but the link was not saved (a retry after a cut connection).
    const { data } = await admin.rpc('staff_login_user_id', { p_email: email });
    return typeof data === 'string' ? data : null;
  },
  async signInToken(email) {
    const { data, error } = await admin.auth.admin.generateLink({ type: 'magiclink', email });
    return error || !data || !data.properties ? null : (data.properties.hashed_token || null);
  },
}));

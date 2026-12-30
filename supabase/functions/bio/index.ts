// Supabase Edge Function "bio": attendance machines send punches here (see core.ts). JWT verification OFF.
// SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY are set by Supabase inside every Edge Function.
import { createClient } from 'npm:@supabase/supabase-js@2.45.4';
import { handle } from './core.ts';

const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!, { auth: { persistSession: false, autoRefreshToken: false } });

Deno.serve((req) => handle(req, {
  async rpc(name, args) {
    const { data, error } = await admin.rpc(name, args);
    return { data, error: error ? { message: error.message } : null };
  },
  now: () => Date.now(),
}));

// KIRO founder portal: add someone to the KIRO team without opening the Supabase dashboard (owner request 25 Dec 2026).
// The founder (signed in with the authenticator code) types email, name and role. This function:
//   1. checks the caller is the founder with two-step sign-in (platform_role() is 'founder' only at aal2),
//   2. creates the person's login if it does not exist yet (confirmed email, long random password nobody sees),
//   3. gives the role through admin_set_team AS THE FOUNDER, so every database rule and the portal log apply
//      (no shop emails, at least one founder), and removes a login it just made if that step is refused,
//   4. returns a 6-digit setup code (Supabase password-recovery code, made without sending any email).
// The person opens /admin/ → "First time? Set up with a code", types email + code + a new password, then sets up
// the authenticator app. The code is shown only to the founder, works once, and expires (Supabase setting, 1 hour).
// No Deno or npm imports here, so the same code runs in the Edge Function and in local tests.

export type RpcResult = { data: unknown; error: { message: string } | null };
export interface Deps {
  callerRpc(token: string, name: string, args: Record<string, unknown>): Promise<RpcResult>;  // runs as the signed-in caller
  createLogin(email: string): Promise<{ id: string | null; exists: boolean; error: string | null }>;
  deleteLogin(id: string): Promise<void>;
  setupCode(email: string): Promise<string | null>;
}

export const CORS: Record<string, string> = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
  'Access-Control-Max-Age': '86400',
};
const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,24}$/;
const ROLES = ['ceo', 'cmo', 'founder'];
const MAX_BODY = 2048;

function reply(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { ...CORS, 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
}
function plain(m: string): string {
  const words = m.includes(':') ? m.slice(m.indexOf(':') + 1).trim() : '';
  if (m.startsWith('not_allowed') || m.startsWith('invalid_input') || m.startsWith('not_found')) return words ? words[0].toUpperCase() + words.slice(1) + '.' : 'Not allowed.';
  return 'The server had a problem. Try again.';
}

export async function handle(req: Request, d: Deps): Promise<Response> {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: CORS });
  if (req.method !== 'POST') return reply(405, { error: 'Use POST.' });
  try {
    const auth = req.headers.get('Authorization') || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
    if (!token) return reply(401, { error: 'Sign in again.' });
    const text = await req.text();
    if (text.length > MAX_BODY) return reply(413, { error: 'Request too large.' });
    let b: any; try { b = JSON.parse(text); } catch { return reply(400, { error: 'Request is not valid.' }); }
    if (!b || typeof b !== 'object' || Array.isArray(b)) return reply(400, { error: 'Request is not valid.' });
    const email = String(b.email || '').trim().toLowerCase(), name = String(b.name || '').trim(), role = String(b.role || '');
    if (!EMAIL.test(email)) return reply(400, { error: 'Type their email.' });
    if (name.length < 1 || name.length > 60) return reply(400, { error: 'Type their name (up to 60 letters).' });
    if (!ROLES.includes(role)) return reply(400, { error: 'Choose CEO, CMO or Founder.' });

    // 1. Founder with two-step sign-in only (checked by the database from the caller's own token).
    const who = await d.callerRpc(token, 'platform_role', {});
    if (who.error || who.data !== 'founder') return reply(403, { error: 'Only the founder, signed in with the authenticator code, can add people to the KIRO team.' });

    // 2. Their login.
    const login = await d.createLogin(email);
    if (login.error) return reply(500, { error: 'Could not make their login. Try again.' });
    const madeNow = !login.exists && !!login.id;

    // 3. The role, as the founder (database rules + portal log).
    const set = await d.callerRpc(token, 'admin_set_team', { p_email: email, p_role: role, p_name: name });
    if (set.error) {
      if (madeNow) { try { await d.deleteLogin(login.id!); } catch { /* left without a role: it can do nothing */ } }
      return reply(400, { error: plain(set.error.message) });
    }

    // 4. Setup code (no email is sent).
    const code = await d.setupCode(email);
    return reply(200, { ok: true, new_login: madeNow, code: code && /^[0-9]{6,10}$/.test(code) ? code : null });
  } catch {
    return reply(500, { error: 'The server had a problem. Try again.' });
  }
}

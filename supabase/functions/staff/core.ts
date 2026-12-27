// KIRO staff sign-in: username + 6-digit passcode (owner decisions 27 Dec 2026; database 0025).
// Anyone can call this (JWT off): it is the sign-in itself. It
//   1. checks the username and passcode with staff_login_check (5 wrong passcodes lock the login for 15 minutes,
//      the same answer for an unknown username and a wrong passcode),
//   2. makes the person's sign-in account the first time (an address on KIRO's own domain that never gets mail,
//      s-<staff id>@staff.kirobill.com, with a long random password nobody knows) and links it to the staff record,
//   3. returns a one-time sign-in token (Supabase magic-link token, made without sending any email). The app turns it
//      into a normal session with auth.verifyOtp({ token_hash, type: 'magiclink' }).
// The passcode is never an account password, so the lock cannot be skipped by signing in another way.
// No Deno or npm imports here, so the same code runs in the Edge Function and in local tests.

export type RpcResult = { data: unknown; error: { message: string } | null };
export interface Deps {
  serviceRpc(name: string, args: Record<string, unknown>): Promise<RpcResult>;   // service role (server only)
  createLogin(email: string): Promise<{ id: string | null; exists: boolean; error: string | null }>;
  findLogin(email: string): Promise<string | null>;                              // the account id for this address
  signInToken(email: string): Promise<string | null>;                           // magic-link token hash, no email sent
}
export const CORS: Record<string, string> = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
  'Access-Control-Max-Age': '86400',
};
const MAX_BODY = 512;
export const USERNAME = /^[a-z][a-z0-9]{2,23}$/;
export const PASSCODE = /^[0-9]{6}$/;
export const loginEmail = (staffId: string) => 's-' + staffId + '@staff.kirobill.com';

function reply(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { ...CORS, 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
}
const WRONG = 'The username or passcode is wrong.';

export async function handle(req: Request, d: Deps): Promise<Response> {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: CORS });
  if (req.method !== 'POST') return reply(405, { error: 'Use POST.' });
  try {
    const text = await req.text();
    if (text.length > MAX_BODY) return reply(413, { error: 'Request too large.' });
    let b: any; try { b = JSON.parse(text); } catch { return reply(400, { error: 'Request is not valid.' }); }
    if (!b || typeof b !== 'object' || Array.isArray(b)) return reply(400, { error: 'Request is not valid.' });
    const username = String(b.username || '').trim().toLowerCase(), passcode = String(b.passcode || '').replace(/\s/g, '');
    if (!USERNAME.test(username)) return reply(400, { error: 'Type your username, like ravi12.' });
    if (!PASSCODE.test(passcode)) return reply(400, { error: 'The passcode is 6 numbers.' });
    const c = await d.serviceRpc('staff_login_check', { p_username: username, p_passcode: passcode });
    if (c.error) return reply(500, { error: 'The server had a problem. Try again.' });
    const r: any = c.data || {};
    if (!r.ok) {
      if (r.reason === 'locked') return reply(423, { error: 'Too many wrong passcodes. This login is locked for 15 minutes, or ask the owner to unlock it.', locked_until: r.locked_until });
      return reply(401, { error: WRONG + (typeof r.tries_left === 'number' && r.tries_left <= 2 ? ' ' + r.tries_left + (r.tries_left === 1 ? ' try' : ' tries') + ' left before it locks.' : '') });
    }
    const email = loginEmail(String(r.staff_id));
    let userId: string | null = r.user_id || null;
    if (!userId) {
      const made = await d.createLogin(email);
      if (made.error) return reply(500, { error: 'Could not make the sign-in. Try again.' });
      userId = made.id || await d.findLogin(email);
      if (!userId) return reply(500, { error: 'Could not make the sign-in. Try again.' });
      const l = await d.serviceRpc('staff_link_user', { p_staff: r.staff_id, p_user: userId });
      if (l.error) return reply(500, { error: 'Could not make the sign-in. Try again.' });
    }
    const token = await d.signInToken(email);
    if (!token) return reply(500, { error: 'Could not sign in. Try again.' });
    return reply(200, { ok: true, token_hash: token, company_id: r.company_id, shop_no: r.shop_no, role: r.role, name: r.name,
      app_id: r.app_id, shop_active: !!r.shop_active });
  } catch (_e) {
    return reply(500, { error: 'The server had a problem. Try again.' });
  }
}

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
  // 0023 hand-out logins (username + one password):
  createLoginWithPassword(email: string, password: string): Promise<{ id: string | null; exists: boolean; error: string | null }>;
  setPassword(id: string, password: string): Promise<string | null>;          // null when done, else the error
  serviceRpc(name: string, args: Record<string, unknown>): Promise<RpcResult>;  // service role (server only)
  randomInt(max: number): number;                                               // 0 .. max-1, from a secure source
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
    if (b.action) return await handout(d, token, b);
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

// ---------------------------------------------------------------- 0023: username + one password
// A one-time password the founder hands over: 12 signs from 31 that are never mixed up (no 0/O, 1/I/L), in 3 groups,
// about 59 bits. A team login must replace it at first sign-in; a demo keeps it until it ends or gets a new one.
const PW_SIGNS = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
export function handoutPassword(d: Deps): string {
  let s = '';
  for (let i = 0; i < 12; i++) { s += PW_SIGNS[d.randomInt(PW_SIGNS.length)]; if (i === 3 || i === 7) s += '-'; }
  return s;
}
const USERNAME = /^[a-z0-9][a-z0-9._-]{2,29}$/;
const UUIDV = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const TEAM_ROLES = ['ceo', 'cmo', 'team', 'sales', 'founder'];
const COUNTRY = /^[A-Z]{2}$/;
const OUTLETS = ['restaurant', 'cafe', 'food_truck', 'cloud_kitchen', 'bar', 'bakery', 'qsr', 'other'];
// Own password rules: at least 10 signs with a letter and a number, and not the handed-out one.
export function ownPasswordProblem(pw: string): string {
  if (typeof pw !== 'string' || pw.length < 10) return 'Use at least 10 letters and numbers.';
  if (pw.length > 72) return 'Use 72 signs or fewer.';
  if (!/[A-Za-z]/.test(pw) || !/[0-9]/.test(pw)) return 'Mix letters and numbers.';
  if (/^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/.test(pw)) return 'Choose your own password, not the one you were given.';
  return '';
}
async function role(d: Deps, token: string): Promise<string | null> {
  const r = await d.callerRpc(token, 'platform_role', {});
  return r.error ? null : (r.data as string | null);
}
async function handout(d: Deps, token: string, b: any): Promise<Response> {
  const act = String(b.action);
  // ---- the signed-in person sets their own password (first sign-in with a handed-out password) ----
  if (act === 'own_password') {
    const st = await d.callerRpc(token, 'my_login_status', {});
    const me: any = st.data;
    if (st.error || !me || me.kind !== 'team' || !UUIDV.test(String(me.user_id))) return reply(403, { error: 'Only a KIRO team login can do this.' });
    const why = ownPasswordProblem(String(b.password || ''));
    if (why) return reply(400, { error: why });
    const err = await d.setPassword(String(me.user_id), String(b.password));
    if (err) return reply(400, { error: /weak|pwned|leak/i.test(err) ? 'This password is too common. Choose another.' : 'Could not set the password. Try again.' });
    const done = await d.serviceRpc('team_password_changed', { p_user: me.user_id });
    if (done.error) return reply(500, { error: 'The server had a problem. Try again.' });
    return reply(200, { ok: true });
  }
  const r = await role(d, token);
  if (!r) return reply(403, { error: 'Sign in to the KIRO portal with your authenticator code first.' });
  // ---- founder: a KIRO team login with a username and one password ----
  if (act === 'team_login') {
    if (r !== 'founder') return reply(403, { error: 'Only the founder can add people to the KIRO team.' });
    const username = String(b.username || '').trim().toLowerCase(), name = String(b.name || '').trim(), rl = String(b.role || '');
    if (!USERNAME.test(username)) return reply(400, { error: 'Username: 3 to 30 small letters or numbers (dot, dash and underscore allowed).' });
    if (name.length < 1 || name.length > 60) return reply(400, { error: 'Type their name (up to 60 letters).' });
    if (!TEAM_ROLES.includes(rl)) return reply(400, { error: 'Choose CEO, CMO, Team, Sales or Founder.' });
    const password = handoutPassword(d), email = username + '@team.kirobill.com';
    const login = await d.createLoginWithPassword(email, password);
    if (login.exists) return reply(400, { error: 'That username is taken. Choose another.' });
    if (login.error || !login.id) return reply(500, { error: 'Could not make the login. Try again.' });
    const set = await d.callerRpc(token, 'admin_add_team_login', { p_user: login.id, p_username: username, p_role: rl, p_name: name });
    if (set.error) { try { await d.deleteLogin(login.id); } catch { /* without a role it can do nothing */ } return reply(400, { error: plain(set.error.message) }); }
    return reply(200, { ok: true, username, password });
  }
  if (act === 'team_reset') {
    if (r !== 'founder') return reply(403, { error: 'Only the founder can do this.' });
    const user = String(b.user_id || '');
    if (!UUIDV.test(user)) return reply(400, { error: 'Request is not valid.' });
    const set = await d.callerRpc(token, 'admin_team_reset', { p_user: user });
    if (set.error) return reply(400, { error: plain(set.error.message) });
    const password = handoutPassword(d);
    const err = await d.setPassword(user, password);
    if (err) return reply(500, { error: 'Could not set the new password. Try again.' });
    return reply(200, { ok: true, username: (set.data as any).username, password });
  }
  // ---- KIRO team (founder, CEO, CMO, team): demos ----
  if (!['founder', 'ceo', 'cmo', 'team'].includes(r)) return reply(403, { error: 'Not allowed.' });
  if (act === 'demo_create') {
    const days = Number(b.days), country = String(b.country || 'IN').toUpperCase(), type = String(b.type || 'restaurant');
    const shop = String(b.shop || '').trim().slice(0, 80), note = String(b.note || '').trim().slice(0, 200);
    if (!Number.isInteger(days) || days < 1 || days > 14) return reply(400, { error: 'A demo lasts 1 to 14 days.' });
    if (!COUNTRY.test(country) || !OUTLETS.includes(type)) return reply(400, { error: 'Choose the country and the type of business.' });
    const password = handoutPassword(d);
    let username = '', login: { id: string | null; exists: boolean; error: string | null } = { id: null, exists: true, error: null };
    for (let i = 0; i < 5 && login.exists; i++) {
      username = 'demo' + String(1000 + d.randomInt(9000));
      login = await d.createLoginWithPassword(username + '@demo.kirobill.com', password);
    }
    if (login.exists || login.error || !login.id) return reply(500, { error: 'Could not make the demo login. Try again.' });
    const set = await d.callerRpc(token, 'admin_create_demo', { p_user: login.id, p_username: username, p_shop: shop, p_country: country, p_type: type, p_days: days, p_note: note });
    if (set.error) { try { await d.deleteLogin(login.id); } catch { /* no place: it can open nothing */ } return reply(400, { error: plain(set.error.message) }); }
    const out: any = set.data || {};
    return reply(200, { ok: true, username, password, shop_no: out.shop_no, expires_at: out.expires_at });
  }
  if (act === 'demo_reset') {
    const company = String(b.company_id || '');
    if (!UUIDV.test(company)) return reply(400, { error: 'Request is not valid.' });
    const set = await d.callerRpc(token, 'admin_demo_reset', { p_company: company });
    if (set.error) return reply(400, { error: plain(set.error.message) });
    const info: any = set.data || {};
    const password = handoutPassword(d);
    const err = await d.setPassword(String(info.user_id), password);
    if (err) return reply(500, { error: 'Could not set the new password. Try again.' });
    return reply(200, { ok: true, username: info.username, password });
  }
  return reply(400, { error: 'Unknown action.' });
}

// Tests the "account" function (0026) against the REAL local Postgres with a stand-in Razorpay: mobile sign-in with
// its lock, paying KIRO (exact amount only, once), and the signed webhook.
// Run: node --experimental-strip-types functions/tests/account.test.ts   (PGHOST/PGPORT/PGUSER set; fresh build)
import { execFileSync } from 'node:child_process';
import { handle, hmacHex, CALLBACK, type Deps } from '../account/core.ts';

function sql(q: string): string { return execFileSync('psql', ['-X', '-q', '-t', '-A', '-v', 'ON_ERROR_STOP=1', '-c', q], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim(); }
function lit(v: unknown): string { if (v === null || v === undefined) return 'null'; const tag = '$q' + Math.random().toString(36).slice(2, 8) + '$'; return tag + String(v) + tag; }
let pass = 0, fail = 0;
function check(name: string, ok: boolean, info: unknown = '') { if (ok) { pass++; console.log('PASS ' + name); } else { fail++; console.log('FAIL ' + name + '  ' + JSON.stringify(info)); } }
const rpc = (token: string | null) => async (name: string, args: Record<string, unknown>) => {
  const named = Object.entries(args).map(([k, v]) => k + ' => ' + lit(v)).join(', ');
  const pre = token ? `select set_config('request.jwt.claims', ${lit(JSON.stringify({ sub: token, role: 'authenticated' }))}, false); set role authenticated; ` : '';
  try { const out = sql(`${pre}select to_jsonb(public.${name}(${named}));`); const l = out.split('\n'); return { data: JSON.parse(l[l.length - 1] || 'null'), error: null }; }
  catch (e: any) { const m = String(e.stderr || e.message).match(/ERROR:\s+(.*)/); return { data: null, error: { message: m ? m[1] : 'error' } }; }
};

// ---- the world: India defaults, one new owner who has made their shop ----
sql(`insert into public.country_defaults (country_code, currency_code, currency_minor_unit, currency_symbol, locale, default_timezone, date_format, tax_system, tax_label, prices_include_tax, receipt_title, default_taxes)
 values ('IN','INR',2,'₹','en-IN','Asia/Kolkata','DD/MM/YYYY','gst','GST',false,'Tax invoice','[{"name":"CGST","bp":250},{"name":"SGST","bp":250}]') on conflict do nothing`);
sql(`insert into public.plans (code, name, price_paise_monthly, max_counters) values ('pro','Pro',0,10) on conflict (code) do nothing`);
const U1 = '00000000-0000-0000-0000-0000000077a1', U2 = '00000000-0000-0000-0000-0000000077a2';
sql(`insert into auth.users (id, email, email_confirmed_at) values ('${U1}', 'meera@shop.in', now()), ('${U2}', 'nobody@shop.in', now()) on conflict do nothing`);
const made = (await rpc(U1)('signup_create_shop', { p: JSON.stringify({ owner_name: 'Meera', shop_name: 'Meera Bakes', mobile: '9811122233', outlet_type: 'bakery' }) })).data as any;
check('the test shop was made', !!made && !!made.company_id, made);
const CO = made.company_id;
const active = () => sql(`select public.company_active('${CO}')`) === 't';

// ---- stand-ins ----
const env: Record<string, string> = { KIRO_RAZORPAY_KEY_ID: 'rzp_test_x', KIRO_RAZORPAY_KEY_SECRET: 'not-a-real-secret', KIRO_RAZORPAY_WEBHOOK_SECRET: 'hook-test-secret' };
let rz: any[] = [], links: Record<string, any> = {}, nextLink = 1, rzDown = false;
const deps: Deps = {
  rpc: (n, a) => rpc(null)(n, a),
  async getUserId(token) { return token === 'tok-meera' ? U1 : token === 'tok-nobody' ? U2 : null; },
  async passwordSignIn(email, password) { return email === 'meera@shop.in' && password === 'Right-pass9' ? { access_token: 'acc-1', refresh_token: 'ref-1' } : null; },
  async razorpay(method, path, body: any) {
    rz.push([method, path, body]);
    if (rzDown) return { status: 500, json: { error: { description: 'down' } } };
    if (method === 'POST' && path === '/v1/payment_links') {
      const id = 'plink_T' + String(nextLink++).padStart(8, '0');
      links[id] = { id, amount: body.amount, amount_paid: 0, currency: 'INR', status: 'created', short_url: 'https://rzp.io/i/' + id.slice(6), payments: [] };
      return { status: 200, json: links[id] };
    }
    const m = path.match(/^\/v1\/payment_links\/(plink_\w+)$/);
    if (method === 'GET' && m && links[m[1]]) return { status: 200, json: links[m[1]] };
    return { status: 404, json: { error: { description: 'not found' } } };
  },
  env: (n) => env[n],
  now: () => Date.now(),
};
async function call(body: unknown, headers: Record<string, string> = {}, raw?: string) {
  const r = await handle(new Request('https://x/functions/v1/account', { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: raw ?? JSON.stringify(body) }), deps);
  return { status: r.status, json: await r.json() };
}
const me = { authorization: 'Bearer tok-meera' };

// ---------- mobile + password ----------
check('MUST REFUSE: not a mobile number', (await call({ action: 'mobile_login', mobile: '12345', password: 'x' })).status === 400);
let r = await call({ action: 'mobile_login', mobile: '+91 98111 22233', password: 'Right-pass9' });
check('mobile + right password: a session comes back', r.status === 200 && r.json.access_token === 'acc-1' && r.json.refresh_token === 'ref-1', r);
check('the email is never sent to the app', !JSON.stringify(r.json).includes('meera@'));
r = await call({ action: 'mobile_login', mobile: '9000000001', password: 'x' });
check('unknown number: the same "wrong" answer', r.status === 401 && r.json.error.startsWith('The mobile number or password is wrong'), r);
for (let i = 0; i < 5; i++) r = await call({ action: 'mobile_login', mobile: '9811122233', password: 'nope' });
r = await call({ action: 'mobile_login', mobile: '9811122233', password: 'Right-pass9' });
check('MUST REFUSE: locked after 5 wrong, even with the right password', r.status === 423, r);
sql(`update public.mobile_login_failures set at = now() - interval '16 minutes'`);
check('works again after 15 minutes', (await call({ action: 'mobile_login', mobile: '9811122233', password: 'Right-pass9' })).status === 200);

// ---------- paying ----------
check('MUST REFUSE: pay without signing in', (await call({ action: 'pay_start' })).status === 401);
check('MUST REFUSE: someone with no shop', (await call({ action: 'pay_start' }, { authorization: 'Bearer tok-nobody' })).status === 403);
delete env.KIRO_RAZORPAY_KEY_SECRET;
check('keys not added yet: says payments are not switched on', (await call({ action: 'pay_start' }, me)).status === 503);
env.KIRO_RAZORPAY_KEY_SECRET = 'not-a-real-secret';
// Founder switch (0034): Razorpay payments to KIRO off -> no new link, plain words; on again -> as before.
sql(`update public.kiro_switches set razorpay_on = false where id = 1`);
const before = rz.length;
r = await call({ action: 'pay_start' }, me);
check('switch off: paying KIRO is paused, in plain words', r.status === 503 && /paused/.test(r.json.error), r);
check('switch off: Razorpay is not asked for a link', rz.length === before);
check('switch off: no payment row is started', sql(`select count(*) from public.kiro_payments where company_id='${CO}'`) === '0');
sql(`update public.kiro_switches set razorpay_on = true where id = 1`);
rzDown = true;
r = await call({ action: 'pay_start' }, me);
check('Razorpay down: plain words, payment marked failed', r.status === 502 && sql(`select count(*) from public.kiro_payments where company_id='${CO}' and status='failed'`) === '1', r);
rzDown = false;
r = await call({ action: 'pay_start' }, me);
const link = Object.keys(links)[0];
const sent = rz.filter((x) => x[0] === 'POST').pop()[2];
check('a Razorpay link for exactly 17,698.82 (1769882 paise), INR, no part payments', r.status === 200 && r.json.amount_paise === 1769882 && sent.amount === 1769882 && sent.currency === 'INR' && sent.accept_partial === false, [r, sent.amount]);
check('the link comes back to the KIRO app, and carries the owner details', sent.callback_url === CALLBACK && sent.customer.email === 'meera@shop.in' && sent.customer.contact === '+919811122233');
check('the app gets the Razorpay page', r.json.short_url === links[link].short_url);
check('tapping Pay again reuses the same link (no double links)', (await call({ action: 'pay_start' }, me)).json.short_url === links[link].short_url && rz.filter((x) => x[0] === 'POST').length === 2);
r = await call({ action: 'pay_check' }, me);
check('not paid yet: waiting, shop still closed', r.json.status === 'waiting' && !active(), r);
sql(`update public.kiro_switches set razorpay_on = false where id = 1`);
r = await call({ action: 'pay_check' }, me);
check('switch off: a link already made is still checked (nobody who paid is lost)', r.status === 200 && r.json.status === 'waiting', r);
sql(`update public.kiro_switches set razorpay_on = true where id = 1`);

// webhook
const ev = (id: string) => JSON.stringify({ event: 'payment_link.paid', payload: { payment_link: { entity: { id, status: 'paid' } } } });
let body = ev(link);
r = await call(null, { 'x-razorpay-signature': 'f'.repeat(64) }, body);
check('MUST REFUSE: webhook with a wrong signature', r.status === 401 && !active());
r = await call(null, { 'x-razorpay-signature': await hmacHex('hook-test-secret', body) }, body);
check('MUST REFUSE: a signed "paid" that Razorpay does not confirm opens nothing', r.status === 200 && r.json.status === 'waiting' && !active(), r);
// pays the wrong amount (should never happen with no part payments, but checked)
links[link].status = 'paid'; links[link].amount_paid = 1769800; links[link].payments = [{ payment_id: 'pay_Wrong00001', amount: 1769800, status: 'captured', method: 'upi' }];
r = await call({ action: 'pay_check' }, me);
check('MUST REFUSE: a different amount never opens the shop', r.json.status === 'amount_wrong' && !active(), r);
// a fresh link, paid properly, confirmed by the webhook
r = await call({ action: 'pay_start' }, me);
const link2 = Object.keys(links)[1];
check('a new link after the wrong one', !!link2 && r.json.short_url === links[link2].short_url, r);
links[link2].status = 'paid'; links[link2].amount_paid = 1769882; links[link2].payments = [{ payment_id: 'pay_Good000001', amount: 1769882, status: 'captured', method: 'upi' }];
body = ev(link2);
r = await call(null, { 'x-razorpay-signature': await hmacHex('hook-test-secret', body) }, body);
check('webhook (signed) + Razorpay confirms: the shop opens', r.status === 200 && r.json.status === 'paid' && active(), r);
r = await call({ action: 'pay_check' }, me);
check('"I have paid" after the webhook: paid, nothing counted twice', r.json.status === 'paid' && sql(`select count(*) from public.subscription_payments where company_id='${CO}'`) === '1', r);
check('MUST REFUSE: paying again a year early', (await call({ action: 'pay_start' }, me)).status === 409);
body = JSON.stringify({ event: 'payment.captured', payload: {} });
check('other Razorpay events are ignored politely', (await call(null, { 'x-razorpay-signature': await hmacHex('hook-test-secret', body) }, body)).json.ignored === true);
body = ev('plink_NotKiro0001');
check('a link that is not a KIRO plan payment is ignored', (await call(null, { 'x-razorpay-signature': await hmacHex('hook-test-secret', body) }, body)).json.ignored === true);
check('MUST REFUSE: unknown action', (await call({ action: 'free_shop' }, me)).status === 400);

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

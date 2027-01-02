// KIRO table QR ordering, customer side (0020). A customer's phone talks only to this function, without signing in.
// It prices every line from the shop's published menu with the app's own bill engine (engine.ts), so the customer is
// charged exactly what the shop's device will bill. Prices, names and totals sent by the phone are ignored.
// Pay-first shops: the payment is made on the shop's own gateway account; the gateway's answer, checked on the
// server, is what marks the order paid. The order then reaches the shop's devices, which send the KOT.
// No Deno or npm imports here, so the same code runs in the Edge Function and in local tests.
import { KiroEngine } from './engine.ts';

export type RpcResult = { data: unknown; error: { message: string } | null };
export interface Pay { url?: string; upi?: string }
export interface Deps {
  rpc(name: string, args: Record<string, unknown>): Promise<RpcResult>;   // service role
  sha256hex(text: string): Promise<string>;
  // Start the gateway payment for a row made by qr_pay_begin; record it; return where the customer pays.
  createPay(provider: string, info: { company: string; paymentId: string; merchantOrderId: string | null; amount: number; label: string; returnUrl: string }): Promise<Pay>;
  // Ask the gateway about a payment and record the answer (paid / failed / expired).
  refreshPay(provider: string, paymentId: string): Promise<void>;
  siteUrl: string;   // https://www.kirobill.com
  // 0040: send a guest's 6-digit code by SMS. smsReady is false until the shop's SMS (DLT template) is set up in the
  // function's secrets; then codes are NOT sent and the server runs in test mode (the staff read the code out).
  smsReady?: boolean;
  sendSms?(phone10: string, code: string, shop: string): Promise<boolean>;
}

export const CORS: Record<string, string> = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
  'Access-Control-Max-Age': '86400',
};
const TOKEN = /^[2-9A-HJ-NP-Z]{20}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const KEY = /^[A-Za-z0-9_-]{24,64}$/;
const IDEM = /^[A-Za-z0-9_-]{8,64}$/;
const ITEM_ID = /^[A-Za-z0-9_-]{1,64}$/;
const MAX_BODY = 16384, MAX_LINES = 50, MAX_QTY = 50;

class Fail extends Error { status: number; constructor(status: number, message: string) { super(message); this.status = status; } }
function reply(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { ...CORS, 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
}
async function rpc(d: Deps, name: string, args: Record<string, unknown>): Promise<any> {
  const r = await d.rpc(name, args);
  if (r.error) throw new Fail(500, 'The server had a problem. Try again.');
  return r.data;
}
const WORDS: Record<string, [number, string]> = {
  not_found: [404, 'This table QR is not valid any more. Please ask the staff.'],
  off: [409, 'This restaurant is not taking orders by QR right now. Please ask the staff.'],
  too_many: [429, 'Too many orders from this table in a short time. Please ask the staff.'],
  no_gateway: [409, 'Online payment is not set up here. Please ask the staff.'],
  too_many_calls: [429, 'You called several times just now. A waiter will come; please wait a moment.'],
  bad_kind: [400, 'Please reload the page and try again.'],
  // 0039 (2 Jan 2027): secure table sessions.
  table_closed: [409, 'This table is not open for ordering yet. Tap Start ordering and wait for the staff to allow your phone.'],
  phone_not_allowed: [403, 'The staff have not allowed this phone to order yet. Please wait, or ask the staff.'],
  too_many_phones: [429, 'Too many phones at this table. Please ask the staff.'],
  // 0040 (2 Jan 2027): guest details and OTP.
  guest_details: [403, 'Please give your name and mobile number first.'],
  bad_name: [400, 'Please type your name.'],
  bad_phone: [400, 'Please type a 10-digit Indian mobile number.'],
  bad_birthday: [400, 'Please pick a real birthday (day and month), or leave it empty.'],
  no_consent: [400, 'Please tick the box to agree, so the restaurant can keep your details.'],
  code_wait: [429, 'A code was just sent. Please wait a few seconds before asking again.'],
  too_many_codes: [429, 'Too many codes were asked for. Please wait 15 minutes, or ask the staff.'],
  wrong_code: [400, 'That code is not right. Please check the SMS and try again.'],
  code_expired: [400, 'This code has expired. Tap Send again.'],
  too_many_tries: [429, 'Too many wrong codes. Tap Send again for a new code.'],
  no_code: [400, 'Please ask for a code first.'],
  sms_failed: [502, 'The SMS could not be sent just now. Please try Send again, or ask the staff.'],
};
function failFor(code: string): Fail { const w = WORDS[code] || [400, 'Something went wrong. Please ask the staff.']; return new Fail(w[0], w[1]); }

type Item = { id: string; catId?: string; name: string; pricePaise: number; foodType?: string; tax?: { code: string; bp: number }[];
  taxRateId?: string; taxRateName?: string; variants?: { name: string; pricePaise: number }[]; soldOut?: boolean };
type Menu = { cats: { id: string; name: string }[]; items: Item[]; ctx: Record<string, unknown> };

function str(v: unknown, max: number): string { return typeof v === 'string' ? v.slice(0, max) : ''; }

// The shop's bill settings for a new dine-in bill, exactly as the app sets them (no service charge, no discount).
function engineCtx(menu: Menu) {
  const c = menu.ctx || {};
  return { regime: c.regime, pricesIncludeTax: !!c.pricesIncludeTax, roundToRupee: !!c.roundToRupee, taxByPlatform: false,
    serviceChargeBp: 0, serviceChargeComponents: [], largeBillBp: Number(c.largeBillBp) || 0, largeBillAbovePaise: Number(c.largeBillAbovePaise) || 0 };
}

// Builds bill lines from what the customer picked, using ONLY the published menu. Throws plain words on a bad pick.
export function buildLines(menu: Menu, picks: unknown): any[] {
  if (!Array.isArray(picks) || !picks.length) throw new Fail(400, 'Your order is empty.');
  if (picks.length > MAX_LINES) throw new Fail(400, 'Too many different dishes in one order. Send it in two parts.');
  const byId = new Map<string, Item>();
  for (const it of menu.items || []) byId.set(it.id, it);
  return picks.map((p: any, i: number) => {
    if (!p || typeof p !== 'object') throw new Fail(400, 'Your order is not valid. Please try again.');
    const id = String(p.id || ''), it = ITEM_ID.test(id) ? byId.get(id) : undefined;
    if (!it) throw new Fail(409, 'A dish in your order is no longer on the menu. Please check your order.');
    if (it.soldOut) throw new Fail(409, it.name + ' is sold out right now. Please remove it.');
    const qty = p.qty;
    if (!Number.isInteger(qty) || qty < 1 || qty > MAX_QTY) throw new Fail(400, 'Choose between 1 and ' + MAX_QTY + ' of each dish.');
    let unit = it.pricePaise, variant = '';
    const vs = Array.isArray(it.variants) ? it.variants : [];
    if (vs.length) {
      const v = vs.find((x) => x.name === p.variant);
      if (!v) throw new Fail(400, 'Choose a size for ' + it.name + '.');
      unit = v.pricePaise; variant = v.name;
    } else if (p.variant) {
      throw new Fail(409, 'A dish in your order has changed. Please check your order.');
    }
    if (!Number.isSafeInteger(unit) || unit < 0) throw new Fail(409, 'A dish in your order has changed. Please check your order.');
    return {
      id: 'q' + i, itemId: it.id, name: it.name, variant, foodType: str(it.foodType, 20), unitPricePaise: unit, unit: 'pc', addons: [], qty,
      taxRateId: str(it.taxRateId, 64), taxRateName: str(it.taxRateName, 64),
      taxComponents: (Array.isArray(it.tax) ? it.tax : []).map((c) => ({ code: c.code, bp: c.bp })),
      note: str(p.note, 80).replace(/[\u0000-\u001f]/g, ' ').trim(),
    };
  });
}
export function priceLines(menu: Menu, lines: any[]) {
  const b = KiroEngine.computeBill({ lines, discount: null, ctx: engineCtx(menu) });
  return { subtotal: b.subtotal, tax: b.tax, roundOff: b.roundOff, total: b.total, taxRows: b.taxRows };
}

async function lookup(d: Deps, token: unknown): Promise<any> {
  const t = String(token || '');
  if (!TOKEN.test(t)) throw failFor('not_found');
  const r = await rpc(d, 'qr_lookup', { p_token: t });
  if (!r || !r.ok) { const f = failFor(r && r.error); (f as any).shop = r && r.shop; throw f; }
  return r;
}
function publicMenu(r: any) {
  const m: Menu = r.menu || { cats: [], items: [], ctx: {} };
  return {
    shop: r.shop, table: r.table, area: r.area, mode: r.mode, payOnline: r.mode === 'pay_first' && !!r.provider, provider: r.provider || null,
    checkPhones: !!r.check_phones, askGuest: !!r.ask_guest, guestOtp: !!r.guest_otp,
    pricesIncludeTax: !!(m.ctx && m.ctx.pricesIncludeTax), cats: (m.cats || []).map((c) => ({ id: c.id, name: c.name })),
    items: (m.items || []).map((it) => ({ id: it.id, catId: it.catId || '', name: it.name, pricePaise: it.pricePaise, foodType: it.foodType || '',
      variants: (it.variants || []).map((v) => ({ name: v.name, pricePaise: v.pricePaise })), soldOut: !!it.soldOut })),
  };
}

async function startPay(d: Deps, orderId: string, keyHash: string, tableName: string): Promise<any> {
  const b = await rpc(d, 'qr_pay_begin', { p_order: orderId, p_key_hash: keyHash });
  if (!b || !b.ok) {
    if (b && b.error === 'state') return { status: b.status };
    throw failFor(b && b.error);
  }
  const st = await rpc(d, 'qr_guest_status', { p_order: orderId, p_key_hash: keyHash });
  if (b.reuse && st && st.payment && (st.payment.url || st.payment.upi)) return { status: st.status, pay: { url: st.payment.url || undefined, upi: st.payment.upi || undefined } };
  const pay = await d.createPay(b.provider, { company: String(b.company_id), paymentId: b.payment_id, merchantOrderId: b.merchant_order_id, amount: Number(b.amount),
    label: 'Table ' + tableName, returnUrl: d.siteUrl + '/t/#o=' + orderId });
  return { status: 'awaiting_payment', pay };
}

async function act(d: Deps, b: any): Promise<unknown> {
  switch (b.action) {
    case 'menu': {
      return publicMenu(await lookup(d, b.token));
    }
    case 'quote': {
      const r = await lookup(d, b.token);
      return priceLines(r.menu, buildLines(r.menu, b.lines));
    }
    case 'order': {
      const r = await lookup(d, b.token);
      const key = String(b.key || ''), idem = String(b.idem || '');
      if (!KEY.test(key) || !IDEM.test(idem)) throw new Fail(400, 'Your order is not valid. Please reload the page.');
      const lines = buildLines(r.menu, b.lines), price = priceLines(r.menu, lines);
      if (price.total < 100) throw new Fail(400, 'The order must be at least ₹1.');
      if (price.total > 50000000) throw new Fail(400, 'This order is too large for QR ordering. Please ask the staff.');
      if (r.mode === 'pay_first' && !r.provider) throw failFor('no_gateway');
      const keyHash = await d.sha256hex(key);
      const note = str(b.note, 200).replace(/[\u0000-\u001f]/g, ' ').trim();
      // 0039: the phone's own secret (from Start ordering). With the shop's phone check on, the database refuses an order
      // unless this phone was allowed by the staff in the table's open session.
      const dev = b.device == null ? '' : String(b.device);
      if (dev && !KEY.test(dev)) throw new Fail(400, 'Please reload the page and try again.');
      const placed = await rpc(d, 'qr_place', { p_token: String(b.token), p_lines: lines, p_total: price.total, p_note: note, p_idem: idem, p_key_hash: keyHash,
        p_device_hash: dev ? await d.sha256hex(dev) : null });
      if (!placed || !placed.ok) throw failFor(placed && placed.error);
      const out: any = { id: placed.id, status: placed.status, mode: placed.mode, total_paise: Number(placed.total_paise) };
      if (placed.status === 'awaiting_payment') Object.assign(out, await startPay(d, placed.id, keyHash, r.table));
      return out;
    }
    case 'status': {
      const id = String(b.id || ''), key = String(b.key || '');
      if (!UUID.test(id) || !KEY.test(key)) throw failFor('not_found');
      const keyHash = await d.sha256hex(key);
      let s = await rpc(d, 'qr_guest_status', { p_order: id, p_key_hash: keyHash });
      if (!s || !s.ok) throw failFor('not_found');
      if (s.status === 'awaiting_payment' && s.payment && s.payment.status === 'created') {
        try { await d.refreshPay(s.payment.provider, s.payment.id); } catch { /* the next check will try again */ }
        s = await rpc(d, 'qr_guest_status', { p_order: id, p_key_hash: keyHash });
      }
      const p = s.payment;
      return { id: s.id, status: s.status, mode: s.mode, table: s.table, total_paise: Number(s.total_paise), reject_reason: s.reject_reason || null,
        lines: (s.lines || []).map((l: any) => ({ name: l.name, variant: l.variant || '', qty: l.qty, unitPricePaise: l.unitPricePaise })),
        pay: p && p.status === 'created' && s.status === 'awaiting_payment' ? { url: p.url || undefined, upi: p.upi || undefined } : null,
        payFailed: !!(p && ['failed','expired','cancelled'].includes(p.status) && s.status === 'awaiting_payment') };
    }
    case 'pay': {
      const id = String(b.id || ''), key = String(b.key || '');
      if (!UUID.test(id) || !KEY.test(key)) throw failFor('not_found');
      const keyHash = await d.sha256hex(key);
      const s = await rpc(d, 'qr_guest_status', { p_order: id, p_key_hash: keyHash });
      if (!s || !s.ok) throw failFor('not_found');
      if (s.status !== 'awaiting_payment') return { status: s.status };
      return startPay(d, id, keyHash, s.table);
    }
    // 0039 (2 Jan 2027): Start ordering. The phone sends its own random secret (kept on the phone); the server stores
    // only its SHA-256. The staff then allow or refuse the phone. The label is a short phone name for the staff card.
    case 'join': {
      const t = String(b.token || ''), dev = String(b.device || '');
      if (!TOKEN.test(t)) throw failFor('not_found');
      if (!KEY.test(dev)) throw new Fail(400, 'Please reload the page and try again.');
      const r = await rpc(d, 'qr_join', { p_token: t, p_key_hash: await d.sha256hex(dev), p_label: str(b.label, 40) });
      if (!r || !r.ok) throw failFor(r && r.error);
      return { check: !!r.check, session: r.session || null, device: r.device || null };
    }
    case 'join_status': {
      const t = String(b.token || ''), dev = String(b.device || '');
      if (!TOKEN.test(t)) throw failFor('not_found');
      if (!KEY.test(dev)) throw new Fail(400, 'Please reload the page and try again.');
      const r = await rpc(d, 'qr_join_status', { p_token: t, p_key_hash: await d.sha256hex(dev) });
      if (!r || !r.ok) throw failFor(r && r.error);
      return { check: !!r.check, session: r.session || null, device: r.device || null, by: r.by || null };
    }
    // 0040 (2 Jan 2027): guest details (name, mobile, birthday day + month) and the SMS code. The phone proves itself
    // with its own secret (the same one used for Start ordering); the code never goes back to the phone.
    case 'guest_state': {
      const t = String(b.token || ''), dev = String(b.device || '');
      if (!TOKEN.test(t)) throw failFor('not_found');
      if (!KEY.test(dev)) throw new Fail(400, 'Please reload the page and try again.');
      const r = await rpc(d, 'qr_guest_state', { p_token: t, p_key_hash: await d.sha256hex(dev) });
      if (!r || !r.ok) throw failFor(r && r.error);
      return { ask: !!r.ask, otp: !!r.otp, status: r.status || 'none', done: !!r.done, name: r.name || null, phoneEnd: r.phoneEnd || null, wait: Number(r.wait) || 0, test: !d.smsReady };
    }
    case 'guest_give': {
      const t = String(b.token || ''), dev = String(b.device || '');
      if (!TOKEN.test(t)) throw failFor('not_found');
      if (!KEY.test(dev)) throw new Fail(400, 'Please reload the page and try again.');
      const bd = b.birthday && typeof b.birthday === 'object' ? b.birthday : null;
      const m = bd && Number.isInteger(bd.month) ? bd.month : null, day = bd && Number.isInteger(bd.day) ? bd.day : null;
      const test = !(d.smsReady && d.sendSms);
      const r = await rpc(d, 'qr_guest_give', { p_token: t, p_key_hash: await d.sha256hex(dev), p_name: str(b.name, 80), p_phone: str(b.phone, 20),
        p_bmonth: m, p_bday: day, p_consent: b.consent === true, p_test: test });
      if (!r || !r.ok) { const f = failFor(r && r.error); if (r && r.wait) (f as any).wait = r.wait; throw f; }
      if (r.status === 'code_sent' && !test) {
        let sent = false;
        try { sent = await d.sendSms!(String(r.phone), String(r.code), String(r.shop || '')); } catch { sent = false; }
        if (!sent) throw failFor('sms_failed');
      }
      return { status: r.status, done: !!r.done, test: r.status === 'code_sent' ? test : undefined, phoneEnd: r.phone ? String(r.phone).slice(-4) : undefined };
    }
    case 'guest_verify': {
      const t = String(b.token || ''), dev = String(b.device || ''), code = String(b.code || '').replace(/\D/g, '');
      if (!TOKEN.test(t)) throw failFor('not_found');
      if (!KEY.test(dev)) throw new Fail(400, 'Please reload the page and try again.');
      if (!/^[0-9]{6}$/.test(code)) throw failFor('wrong_code');
      const r = await rpc(d, 'qr_guest_verify', { p_token: t, p_key_hash: await d.sha256hex(dev), p_code: code });
      if (!r || !r.ok) { const f = failFor(r && r.error); if (r && r.left != null) (f as any).left = r.left; throw f; }
      return { status: r.status, done: !!r.done };
    }
    // Stage 2 (1 Jan 2027, database 0035): call a waiter, ask for the bill, or ask for water.
    case 'call': {
      // 0036 (1 Jan 2027): "manager" added; water and bill carry a choice (checked here and again in the database).
      const t = String(b.token || ''), key = String(b.key || ''), kind = String(b.kind || ''), detail = b.detail == null ? '' : String(b.detail);
      if (!TOKEN.test(t)) throw failFor('not_found');
      if (!KEY.test(key)) throw new Fail(400, 'Please reload the page and try again.');
      if (!['waiter', 'bill', 'water', 'manager'].includes(kind)) throw failFor('bad_kind');
      const CHOICES: Record<string, string[]> = { water: ['normal', 'bottle', 'warm'], bill: ['cash', 'upi', 'card'] };
      if (detail && !(CHOICES[kind] || []).includes(detail)) throw failFor('bad_kind');
      const args: Record<string, unknown> = { p_token: t, p_kind: kind, p_key_hash: await d.sha256hex(key) };
      if (detail) args.p_detail = detail;
      const r = await rpc(d, 'qr_call', args);
      if (!r || !r.ok) throw failFor(r && r.error);
      return { id: r.id, kind: r.kind, status: r.status, detail: r.detail || null, again: !!r.again };
    }
    case 'call_status': {
      const id = String(b.id || ''), key = String(b.key || '');
      if (!UUID.test(id) || !KEY.test(key)) throw failFor('not_found');
      const s = await rpc(d, 'qr_call_status', { p_id: id, p_key_hash: await d.sha256hex(key) });
      if (!s || !s.ok) throw failFor('not_found');
      return { id: s.id, kind: s.kind, status: s.status, detail: s.detail || null, name: s.name || null };
    }
    default:
      throw new Fail(400, 'Unknown action.');
  }
}

export async function handle(req: Request, d: Deps): Promise<Response> {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: CORS });
  if (req.method !== 'POST') return reply(405, { error: 'Use POST.' });
  try {
    const text = await req.text();
    if (text.length > MAX_BODY) throw new Fail(413, 'Your order is too large. Send it in two parts.');
    let b: any;
    try { b = JSON.parse(text); } catch { throw new Fail(400, 'Your order is not valid. Please reload the page.'); }
    if (!b || typeof b !== 'object' || Array.isArray(b)) throw new Fail(400, 'Your order is not valid. Please reload the page.');
    return reply(200, await act(d, b));
  } catch (e: any) {
    if (e instanceof Fail || (e && typeof e.status === 'number' && typeof e.message === 'string' && e.status >= 400 && e.status < 600)) {
      const body: any = { error: e.message }; if (e.shop) body.shop = e.shop;
      if (e.wait != null) body.wait = e.wait; if (e.left != null) body.left = e.left;
      return reply(e.status, body);
    }
    return reply(500, { error: 'The server had a problem. Please try again or ask the staff.' });
  }
}

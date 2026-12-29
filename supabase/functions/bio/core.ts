// KIRO attendance machines (0030). JWT verification OFF: machines cannot sign in. A machine is trusted only if the shop
// added it in KIRO (and, for Hikvision and the open API, sends the secret key KIRO showed once).
//   ZKTeco family (ZKTeco, eSSL, Realtime, Identix, ...): the machine's "cloud server" push (ADMS / iclock protocol).
//     The machine calls  <server>/iclock/cdata  and  <server>/iclock/getrequest , naming itself by serial number (SN).
//   Hikvision: "HTTP listening" (event push) to  <server>/bio/hik/<serial>/<key> , multipart or JSON events.
//   Anything else (Suprema, Mantra, a middleware, a script): POST <server>/bio/api with JSON, headers
//     x-kiro-machine: <serial>   x-kiro-key: <key>   body {"punches":[{"person":"12","at":"2026-12-29T09:02:11+05:30"}]}
// No Deno or npm imports here, so the same code runs in the Edge Function and in local tests.

export type RpcResult = { data: unknown; error: { message: string } | null };
export interface Deps { rpc(name: string, args: Record<string, unknown>): Promise<RpcResult>; now(): number }
export interface Row { person: string; at: string; method: string }

const SERIAL = /^[A-Za-z0-9._-]{3,40}$/;
const PERSON = /^[A-Za-z0-9_-]{1,24}$/;
const KEY = /^[0-9a-f]{36}$/;

const text = (body: string, status = 200) => new Response(body, { status, headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' } });
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });

// ZKTeco "verify" numbers to a plain word.
export function zkMethod(v: string): string {
  const n = Number(v);
  return n === 1 ? 'finger' : n === 15 ? 'face' : n === 4 || n === 2 ? 'card' : n === 0 || n === 3 ? 'password' : n === 25 ? 'palm' : 'other';
}
// "2026-12-29 09:02:11" in the machine's own clock (offset in minutes from UTC) -> ISO with that offset.
export function localToIso(s: string, offsetMin: number): string | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})$/.exec(String(s || '').trim());
  if (!m) return null;
  const sign = offsetMin < 0 ? '-' : '+', a = Math.abs(offsetMin);
  const off = sign + String(Math.floor(a / 60)).padStart(2, '0') + ':' + String(a % 60).padStart(2, '0');
  const iso = `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}${off}`;
  return Number.isNaN(Date.parse(iso)) ? null : iso;
}
// ATTLOG body: one punch per line, tab separated: PIN, time, status, verify, workcode, ...
export function parseZkAttlog(body: string, offsetMin: number): Row[] {
  const out: Row[] = [];
  for (const line of String(body || '').split(/\r?\n/)) {
    const f = line.split('\t');
    if (f.length < 2) continue;
    const person = f[0].trim(), at = localToIso(f[1], offsetMin);
    if (!PERSON.test(person) || !at) continue;
    out.push({ person, at, method: zkMethod(f[3] ?? '') });
    if (out.length >= 1000) break;
  }
  return out;
}
// Hikvision event push: JSON, or multipart with a JSON part. Keeps only events that name a person.
export function parseHik(body: string): Row[] {
  const out: Row[] = [];
  const chunks: string[] = [];
  const s = String(body || '');
  // Every top-level {...} block in the body (multipart parts carry one JSON each; pictures are skipped).
  let depth = 0, start = -1, inStr = false, esc = false;
  for (let i = 0; i < s.length && chunks.length < 50; i++) {
    const c = s[i];
    if (inStr) { if (esc) esc = false; else if (c === '\\') esc = true; else if (c === '"') inStr = false; continue; }
    if (c === '"' && depth > 0) { inStr = true; continue; }
    if (c === '{') { if (depth === 0) start = i; depth++; }
    else if (c === '}' && depth > 0) { depth--; if (depth === 0 && start >= 0) { chunks.push(s.slice(start, i + 1)); start = -1; } }
  }
  for (const c of chunks) {
    let j: any; try { j = JSON.parse(c); } catch { continue; }
    const ev = j && (j.AccessControllerEvent || (j.EventNotificationAlert && j.EventNotificationAlert.AccessControllerEvent));
    const when = j && (j.dateTime || (j.EventNotificationAlert && j.EventNotificationAlert.dateTime));
    if (!ev || !when) continue;
    const person = String(ev.employeeNoString ?? ev.employeeNo ?? '').trim();
    if (!PERSON.test(person) || Number.isNaN(Date.parse(when))) continue;
    const mode = String(ev.currentVerifyMode || '').toLowerCase();
    out.push({ person, at: String(when), method: /face/.test(mode) ? 'face' : /fp|finger/.test(mode) ? 'finger' : /card/.test(mode) ? 'card' : 'other' });
  }
  return out;
}
export function parseApi(body: unknown): Row[] | null {
  const b = body as any;
  if (!b || !Array.isArray(b.punches) || b.punches.length > 1000) return null;
  return b.punches.map((p: any) => ({ person: String(p && p.person || '').trim(), at: String(p && p.at || ''), method: String(p && p.method || 'other') }));
}

async function ingest(d: Deps, brand: string, serial: string, key: string | null, rows: Row[]) {
  const r = await d.rpc('bio_ingest', { p_brand: brand, p_serial: serial, p_key: key, p_rows: rows });
  return r.error ? { ok: false, reason: 'server' } : (r.data as any);
}

export async function handle(req: Request, d: Deps): Promise<Response> {
  const url = new URL(req.url);
  const path = url.pathname.replace(/\/+$/, '');

  // ---------- ZKTeco family (ADMS push) ----------
  const zk = /\/iclock\/(cdata|getrequest|devicecmd|registry|push|ping)(\.aspx)?$/i.exec(path);
  if (zk) {
    const sn = String(url.searchParams.get('SN') || url.searchParams.get('sn') || '').trim();
    if (!SERIAL.test(sn)) return text('Unknown machine', 400);
    const chk = await d.rpc('bio_check', { p_brand: 'zk', p_serial: sn, p_key: null });
    const c = chk.data as any;
    if (chk.error || !c || !c.ok) return text('Unknown machine. Add its serial number in KIRO: Staff > Attendance > Machines.', 404);
    const op = zk[1].toLowerCase();
    if (op === 'cdata' && req.method === 'GET') {
      // Handshake: what to send. Only attendance punches, at once.
      const tz = (c.tz_offset_min ?? 330) / 60;
      return text([`GET OPTION FROM: ${sn}`, 'ATTLOGStamp=None', 'OPERLOGStamp=9999', 'ATTPHOTOStamp=9999', 'ErrorDelay=30', 'Delay=10',
        'TransTimes=00:00;14:05', 'TransInterval=1', 'TransFlag=TransData AttLog', `TimeZone=${tz}`, 'Realtime=1', 'Encrypt=None'].join('\n'));
    }
    if (op === 'cdata' && req.method === 'POST') {
      const table = String(url.searchParams.get('table') || '').toUpperCase();
      const body = await req.text();
      if (table !== 'ATTLOG') return text('OK');                 // user lists, photos, logs: not needed
      const rows = parseZkAttlog(body, c.tz_offset_min ?? 330);
      if (!rows.length) return text('OK: 0');
      const r = await ingest(d, 'zk', sn, null, rows);
      return r && r.ok ? text('OK: ' + rows.length) : text('ERROR', 503);   // the machine keeps the punches and sends again
    }
    return text('OK');                                             // getrequest / devicecmd / ping: no commands for the machine
  }

  // ---------- Hikvision (HTTP listening) ----------
  const hik = /\/bio\/hik\/([A-Za-z0-9._-]{3,40})\/([0-9a-f]{36})$/.exec(path);
  if (hik) {
    if (req.method !== 'POST') return text('OK');
    const body = (await req.text()).slice(0, 2_000_000);
    const rows = parseHik(body);
    if (!rows.length) {
      const chk = await d.rpc('bio_check', { p_brand: 'hik', p_serial: hik[1], p_key: hik[2] });
      return (chk.data as any)?.ok ? text('OK') : text('Unknown machine or wrong key', 403);
    }
    const r = await ingest(d, 'hik', hik[1], hik[2], rows);
    return r && r.ok ? text('OK') : r && (r.reason === 'unknown' || r.reason === 'key') ? text('Unknown machine or wrong key', 403) : text('ERROR', 503);
  }

  // ---------- open punch API ----------
  if (/\/bio\/api$/.test(path)) {
    if (req.method !== 'POST') return json({ ok: false, error: 'Use POST' }, 405);
    const serial = String(req.headers.get('x-kiro-machine') || '').trim(), key = String(req.headers.get('x-kiro-key') || '').trim();
    if (!SERIAL.test(serial) || !KEY.test(key)) return json({ ok: false, error: 'Send headers x-kiro-machine and x-kiro-key' }, 401);
    let body: unknown; try { body = JSON.parse((await req.text()).slice(0, 1_000_000)); } catch { return json({ ok: false, error: 'Body must be JSON' }, 400); }
    const rows = parseApi(body);
    if (!rows) return json({ ok: false, error: 'Send {"punches":[{"person":"12","at":"2026-12-29T09:02:11+05:30"}]}, at most 1000' }, 400);
    const r = await ingest(d, 'api', serial, key, rows);
    if (r && r.ok) return json({ ok: true, saved: r.saved, skipped: r.skipped });
    return r && (r.reason === 'unknown' || r.reason === 'key') ? json({ ok: false, error: 'Unknown machine or wrong key' }, 403) : json({ ok: false, error: 'Try again' }, 503);
  }
  return text('Not found', 404);
}

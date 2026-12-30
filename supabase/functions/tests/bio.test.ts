// Tests the "bio" Edge Function (attendance machines, 0030) against the REAL local Postgres (shop A from 10_backend_tests.sql).
// Run: node --experimental-strip-types functions/tests/bio.test.ts   (PGHOST/PGPORT/PGUSER set)
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { handle, parseZkAttlog, localToIso, parseHik } from '../bio/core.ts';

const A = 'aaaaaaaa-0000-0000-0000-000000000001';
function sql(q: string): string { return execFileSync('psql', ['-X', '-q', '-t', '-A', '-v', 'ON_ERROR_STOP=1', '-c', q], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim(); }
function lit(v: unknown): string { if (v === null || v === undefined) return 'null'; if (typeof v === 'object') v = JSON.stringify(v); const t = '$q' + Math.random().toString(36).slice(2, 8) + '$'; return t + String(v) + t; }
async function rpc(name: string, args: Record<string, unknown>) {
  const named = Object.entries(args).map(([k, v]) => k + ' => ' + lit(v) + (v !== null && typeof v === 'object' ? '::jsonb' : '')).join(', ');
  try { return { data: JSON.parse(sql(`set role service_role; select to_jsonb(public.${name}(${named}));`) || 'null'), error: null }; }
  catch (e: any) { const m = String(e.stderr || e.message).match(/ERROR:\s+(.*)/); return { data: null, error: { message: m ? m[1] : 'error' } }; }
}
let pass = 0, fail = 0;
function check(name: string, ok: boolean, info: unknown = '') { if (ok) { pass++; console.log('PASS ' + name); } else { fail++; console.log('FAIL ' + name + '  ' + JSON.stringify(info)); } }
const D = { rpc, now: () => Date.now() };
const H = 'https://smpqzjflsmtwkprrrbdw.supabase.co/functions/v1/bio';
const call = async (method: string, path: string, body?: string, headers: Record<string, string> = {}) => {
  const r = await handle(new Request(H + path, { method, body, headers }), D); return { status: r.status, text: await r.text() };
};
const KEY = 'a'.repeat(36), KEY2 = 'b'.repeat(36);
const hex = (s: string) => createHash('sha256').update(s).digest('hex');
sql(`delete from public.bio_punches; delete from public.bio_devices;
insert into public.bio_devices (company_id, brand, serial_no, name, key_hash) values
 ('${A}', 'zk', 'CQZ72345', 'Front door', null), ('${A}', 'hik', 'DS-K1T341', 'Kitchen face', '${hex(KEY)}'), ('${A}', 'api', 'BIOSTAR-1', 'Suprema', '${hex(KEY2)}');`);
const count = () => Number(sql(`select count(*) from public.bio_punches where company_id = '${A}'`));

// ----- pure parts
check('machine clock + India offset -> exact time', localToIso('2026-12-29 09:02:11', 330) === '2026-12-29T09:02:11+05:30');
check('a broken time is refused', localToIso('29/12/2026 9:02', 330) === null);
const rows = parseZkAttlog('12\t2026-12-29 09:02:11\t0\t1\t0\t0\n13\t2026-12-29 09:05:00\t0\t15\t0\n\nbad line\n12 3\t2026-12-29 09:00:00\t0\t1', 330);
check('ZK lines: 2 good punches, fingerprint and face; bad lines skipped', rows.length === 2 && rows[0].method === 'finger' && rows[1].method === 'face', rows);

// ----- ZKTeco push
let r = await call('GET', '/iclock/cdata?SN=NOPE123&options=all&pushver=2.4.1');
check('MUST REFUSE: an unknown ZK machine', r.status === 404 && /Add its serial/.test(r.text), r);
r = await call('GET', '/iclock/cdata?SN=CQZ72345&options=all&pushver=2.4.1');
check('ZK handshake: asks only for punches, India time 5.5', r.status === 200 && r.text.includes('GET OPTION FROM: CQZ72345') && r.text.includes('TimeZone=5.5') && r.text.includes('Realtime=1'), r.text);
r = await call('POST', '/iclock/cdata?SN=CQZ72345&table=ATTLOG&Stamp=9999', '12\t2026-12-29 09:02:11\t0\t1\t0\t0\n12\t2026-12-29 18:31:00\t1\t1\t0\t0\n');
check('ZK punches saved: answer "OK: 2"', r.status === 200 && r.text === 'OK: 2' && count() === 2, r);
check('stored at the right moment (09:02:11 IST = 03:32:11 UTC)', sql(`select to_char(min(punched_at) at time zone 'UTC', 'HH24:MI:SS') from public.bio_punches`) === '03:32:11');
r = await call('POST', '/iclock/cdata?SN=CQZ72345&table=ATTLOG&Stamp=9999', '12\t2026-12-29 09:02:11\t0\t1\t0\t0\n');
check('the machine sends the same punch again: stored once', r.text === 'OK: 1' && count() === 2, r);
r = await call('POST', '/iclock/cdata?SN=CQZ72345&table=OPERLOG', 'OPLOG 4\t0\t2026-12-29 09:00:00\t0\t0\t0\t0');
check('other machine logs are accepted and ignored', r.text === 'OK' && count() === 2);
r = await call('GET', '/iclock/getrequest?SN=CQZ72345');
check('ZK asks for commands: none', r.text === 'OK');
r = await call('POST', '/iclock/cdata?SN=CQZ72345&table=ATTLOG', '12\t2026-12-29 09:02:11\t0\t1');
check('also works through the website address (/iclock/... at the root)', r.status === 200);

// ----- Hikvision
const hikJson = (emp: string, t: string) => JSON.stringify({ ipAddress: '192.168.1.64', dateTime: t, eventType: 'AccessControllerEvent', AccessControllerEvent: { majorEventType: 5, subEventType: 75, employeeNoString: emp, currentVerifyMode: 'cardOrFaceOrFp' } });
const mp = '--MIME_boundary\r\nContent-Disposition: form-data; name="AccessControllerEvent"\r\nContent-Type: application/json\r\n\r\n' + hikJson('7', '2026-12-29T09:05:00+05:30') +
  '\r\n--MIME_boundary\r\nContent-Disposition: form-data; name="Picture"; filename="p.jpg"\r\nContent-Type: image/jpeg\r\n\r\n\xff\xd8{not json}\xff\xd9\r\n--MIME_boundary--\r\n';
check('Hikvision event (with a picture) -> 1 punch', parseHik(mp).length === 1 && parseHik(mp)[0].person === '7');
check('a door event without a person is ignored', parseHik(JSON.stringify({ dateTime: '2026-12-29T09:05:00+05:30', AccessControllerEvent: { majorEventType: 3 } })).length === 0);
r = await call('POST', '/bio/hik/DS-K1T341/' + KEY, mp, { 'Content-Type': 'multipart/form-data; boundary=MIME_boundary' });
check('Hikvision punch saved', r.text === 'OK' && count() === 3, r);
r = await call('POST', '/bio/hik/DS-K1T341/' + 'c'.repeat(36), mp);
check('MUST REFUSE: Hikvision with a wrong key', r.status === 403 && count() === 3, r);
r = await call('POST', '/bio/hik/DS-K1T341/' + KEY, JSON.stringify({ dateTime: '2026-12-29T09:05:00+05:30', eventType: 'heartBeat' }));
check('Hikvision heartbeat: OK, nothing saved', r.text === 'OK' && count() === 3);

// ----- open API (Suprema, Mantra, middleware)
r = await call('POST', '/bio/api', JSON.stringify({ punches: [{ person: '21', at: '2026-12-29T10:00:00+05:30', method: 'finger' }, { person: '22', at: 'nope' }] }), { 'x-kiro-machine': 'BIOSTAR-1', 'x-kiro-key': KEY2 });
check('API: 1 saved, 1 skipped', r.status === 200 && JSON.parse(r.text).saved === 1 && JSON.parse(r.text).skipped === 1 && count() === 4, r);
r = await call('POST', '/bio/api', JSON.stringify({ punches: [] }), { 'x-kiro-machine': 'BIOSTAR-1', 'x-kiro-key': KEY });
check('MUST REFUSE: API with another machine\'s key', r.status === 403, r);
r = await call('POST', '/bio/api', JSON.stringify({ punches: [] }));
check('MUST REFUSE: API without the headers', r.status === 401);
r = await call('POST', '/bio/api', 'not json', { 'x-kiro-machine': 'BIOSTAR-1', 'x-kiro-key': KEY2 });
check('MUST REFUSE: API body that is not JSON', r.status === 400);
r = await call('GET', '/bio/other');
check('unknown address: 404', r.status === 404);

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

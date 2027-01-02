-- 0040_guest_details.sql  (KIRO, 2 Jan 2027). Safe to run twice. Needs 0039 (table sessions).
-- Guest details on the table QR (owner request 2 Jan 2027; roadmap phase 4 "customer profiles + OTP").
-- Owner choices: name and phone are required, birthday is optional; the OTP goes by SMS; a phone whose number was
-- checked by OTP needs no "Allow" from the waiter (the first phone at a closed table still needs staff to open it).
--
-- Model
--   * qr_shops.ask_guest: the table page asks for name + mobile (+ birthday day and month, optional) before ordering.
--   * qr_shops.guest_otp: the mobile number must also be checked with a 6-digit code sent by SMS.
--     Until the shop's SMS (DLT) is approved, the server runs in TEST MODE: no SMS is sent and the code is shown
--     to the staff in the app (QR orders), who tell the guest. The Edge Function decides this (p_test).
--   * qr_guests: one row per shop per mobile number (the shop's guest list): name, birthday (day and month only,
--     never the year), consent time, first/last visit, number of visits, when the number was checked.
--   * qr_guest_links: which phone (the table page's own secret, stored as SHA-256) gave which details, for this
--     table, valid 12 hours. Codes are stored only as SHA-256, expire in 10 minutes, allow 5 tries.
--   * Limits: one code per 30 s per phone, 3 per 15 min; 5 per mobile number per hour; 200 per shop per hour.
--   * With ask_guest on, the database refuses a QR order from a phone that has not given its details (and, with
--     guest_otp on, checked its number). Orders carry guest_id.
-- Privacy: guests tick a consent box (the time is kept). Only the owner and managers can read or remove the guest
-- list; waiters see a first name and the last 4 digits on the phone card. Nobody reads these tables directly.

alter table public.qr_shops add column if not exists ask_guest boolean not null default false;
alter table public.qr_shops add column if not exists guest_otp boolean not null default false;

create table if not exists public.qr_guests (
  id           uuid primary key default gen_random_uuid(),
  company_id   uuid not null references public.companies(id) on delete cascade,
  phone        text not null check (phone ~ '^[6-9][0-9]{9}$'),
  name         text not null check (char_length(name) between 1 and 60),
  bday_month   smallint check (bday_month between 1 and 12),
  bday_day     smallint check (bday_day between 1 and 31),
  consent_at   timestamptz not null,
  verified_at  timestamptz,
  first_seen   timestamptz not null default now(),
  last_seen    timestamptz not null default now(),
  visits       int not null default 1,
  check ((bday_month is null) = (bday_day is null)),
  unique (company_id, phone)
);
create index if not exists qr_guests_seen on public.qr_guests (company_id, last_seen desc);

create table if not exists public.qr_guest_links (
  id            uuid primary key default gen_random_uuid(),
  company_id    uuid not null references public.companies(id) on delete cascade,
  qr_table_id   uuid not null references public.qr_tables(id) on delete cascade,
  key_hash      text not null check (key_hash ~ '^[0-9a-f]{64}$'),
  guest_id      uuid references public.qr_guests(id) on delete cascade,
  name          text not null check (char_length(name) between 1 and 60),
  phone         text not null check (phone ~ '^[6-9][0-9]{9}$'),
  bday_month    smallint check (bday_month between 1 and 12),
  bday_day      smallint check (bday_day between 1 and 31),
  status        text not null check (status in ('given', 'code_sent', 'verified')),
  code_hash     text check (code_hash is null or code_hash ~ '^[0-9a-f]{64}$'),
  code_expires  timestamptz,
  code_tries    int not null default 0,
  sends         int not null default 0,
  window_start  timestamptz,
  last_send_at  timestamptz,
  test_code     text check (test_code is null or test_code ~ '^[0-9]{6}$'),
  created_at    timestamptz not null default now(),
  updated_at    timestamptz not null default now(),
  unique (qr_table_id, key_hash)
);
create index if not exists qr_guest_links_shop on public.qr_guest_links (company_id, status, updated_at);
create index if not exists qr_guest_links_phone on public.qr_guest_links (company_id, phone, last_send_at);

alter table public.guest_orders add column if not exists guest_id uuid references public.qr_guests(id) on delete set null;

alter table public.qr_guests enable row level security;
alter table public.qr_guest_links enable row level security;
revoke all on table public.qr_guests, public.qr_guest_links from public, anon, authenticated;

-- ---------- Helpers ----------
create or replace function public.qr_sha(p text) returns text language sql immutable set search_path = public, pg_temp as $$
  select encode(sha256(convert_to(p, 'UTF8')), 'hex') $$;
revoke all on function public.qr_sha(text) from public, anon, authenticated;

-- A phone's live details for this table (given in the last 12 hours), or nothing.
create or replace function public.qr_guest_link_of(p_qr_table uuid, p_key_hash text) returns public.qr_guest_links
language sql stable security definer set search_path = public, pg_temp as $$
  select * from public.qr_guest_links where qr_table_id = p_qr_table and key_hash = coalesce(p_key_hash, '') and updated_at > now() - interval '12 hours' $$;
revoke all on function public.qr_guest_link_of(uuid, text) from public, anon, authenticated;

-- Has this phone done what the shop asks? (details given; with OTP on, number checked)
create or replace function public.qr_guest_done(p_shop public.qr_shops, l public.qr_guest_links) returns boolean
language sql stable set search_path = public, pg_temp as $$
  select case when not coalesce(p_shop.ask_guest, false) then true
              when l.id is null then false
              when coalesce(p_shop.guest_otp, false) then l.status = 'verified'
              else l.status in ('given', 'verified') end $$;
revoke all on function public.qr_guest_done(public.qr_shops, public.qr_guest_links) from public, anon, authenticated;

-- Save the guest in the shop's list (one row per mobile number). A new visit counts after 6 hours.
create or replace function public.qr_guest_upsert(l public.qr_guest_links, p_verified boolean) returns uuid
language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare v_id uuid;
begin
  insert into public.qr_guests (company_id, phone, name, bday_month, bday_day, consent_at, verified_at)
  values (l.company_id, l.phone, l.name, l.bday_month, l.bday_day, now(), case when p_verified then now() end)
  on conflict (company_id, phone) do update set
    name = excluded.name,
    bday_month = coalesce(excluded.bday_month, public.qr_guests.bday_month),
    bday_day = case when excluded.bday_month is null then public.qr_guests.bday_day else excluded.bday_day end,
    consent_at = now(),
    verified_at = coalesce(excluded.verified_at, public.qr_guests.verified_at),
    visits = public.qr_guests.visits + case when public.qr_guests.last_seen < now() - interval '6 hours' then 1 else 0 end,
    last_seen = now()
  returning id into v_id;
  return v_id;
end $$;
revoke all on function public.qr_guest_upsert(public.qr_guest_links, boolean) from public, anon, authenticated;

-- ---------- Guest (through the "table" Edge Function, service role only) ----------
-- What the table page must ask for, and where this phone stands.
create or replace function public.qr_guest_state(p_token text, p_key_hash text)
returns jsonb language plpgsql stable security definer set search_path = public, pg_temp as $$
declare t public.qr_tables; sh public.qr_shops; l public.qr_guest_links;
begin
  select * into t from public.qr_tables where token = p_token and active;
  if not found then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  select * into sh from public.qr_shops where company_id = t.company_id;
  if sh.company_id is null or not sh.enabled then return jsonb_build_object('ok', false, 'error', 'off'); end if;
  if not sh.ask_guest then return jsonb_build_object('ok', true, 'ask', false, 'otp', false, 'status', 'none'); end if;
  l := public.qr_guest_link_of(t.id, p_key_hash);
  return jsonb_build_object('ok', true, 'ask', true, 'otp', sh.guest_otp,
    'status', case when l.id is null then 'none' when l.status = 'code_sent' and l.code_expires < now() then 'expired' else l.status end,
    'done', public.qr_guest_done(sh, l),
    'name', l.name, 'phoneEnd', case when l.id is not null then right(l.phone, 4) end,
    'wait', case when l.last_send_at is not null then greatest(0, 30 - extract(epoch from now() - l.last_send_at)::int) else 0 end);
end $$;
revoke all on function public.qr_guest_state(text, text) from public, anon, authenticated;
grant execute on function public.qr_guest_state(text, text) to service_role;

-- The guest gives name, mobile and (optionally) birthday, and agrees. With OTP on, a new code is made; it is returned
-- ONLY to the Edge Function, which sends it by SMS (or, in test mode, it is kept for the staff to read out).
create or replace function public.qr_guest_give(p_token text, p_key_hash text, p_name text, p_phone text, p_bmonth int, p_bday int, p_consent boolean, p_test boolean)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare t public.qr_tables; sh public.qr_shops; l public.qr_guest_links; n int; v_code text; v_gid uuid;
        v_name text := left(nullif(btrim(regexp_replace(regexp_replace(coalesce(p_name, ''), '[\x00-\x1f<>"`{}\\]', '', 'g'), '\s+', ' ', 'g')), ''), 60);
        v_phone text := right(regexp_replace(coalesce(p_phone, ''), '\D', '', 'g'), 10);
begin
  if coalesce(p_key_hash, '') !~ '^[0-9a-f]{64}$' then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  select * into t from public.qr_tables where token = p_token and active;
  if not found then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  select * into sh from public.qr_shops where company_id = t.company_id;
  if sh.company_id is null or not sh.enabled or not public.company_active(t.company_id) then return jsonb_build_object('ok', false, 'error', 'off'); end if;
  if not sh.ask_guest then return jsonb_build_object('ok', true, 'status', 'none', 'done', true); end if;
  -- Check what the guest typed.
  if v_name is null or char_length(v_name) < 2 then return jsonb_build_object('ok', false, 'error', 'bad_name'); end if;
  if char_length(regexp_replace(coalesce(p_phone, ''), '\D', '', 'g')) not in (10, 12) or v_phone !~ '^[6-9][0-9]{9}$'
     or (char_length(regexp_replace(coalesce(p_phone, ''), '\D', '', 'g')) = 12 and left(regexp_replace(p_phone, '\D', '', 'g'), 2) <> '91') then
    return jsonb_build_object('ok', false, 'error', 'bad_phone'); end if;
  if (p_bmonth is null) <> (p_bday is null) then return jsonb_build_object('ok', false, 'error', 'bad_birthday'); end if;
  if p_bmonth is not null then
    if p_bmonth not between 1 and 12 or p_bday not between 1 and 31 then return jsonb_build_object('ok', false, 'error', 'bad_birthday'); end if;
    begin perform make_date(2000, p_bmonth, p_bday); exception when others then return jsonb_build_object('ok', false, 'error', 'bad_birthday'); end;
  end if;
  if not coalesce(p_consent, false) then return jsonb_build_object('ok', false, 'error', 'no_consent'); end if;

  perform pg_advisory_xact_lock(hashtextextended('kiro-guest:' || t.id::text || ':' || p_key_hash, 0));
  delete from public.qr_guest_links where company_id = t.company_id and updated_at < now() - interval '2 days';
  select * into l from public.qr_guest_links where qr_table_id = t.id and key_hash = p_key_hash;

  if not sh.guest_otp then
    insert into public.qr_guest_links (company_id, qr_table_id, key_hash, name, phone, bday_month, bday_day, status)
    values (t.company_id, t.id, p_key_hash, v_name, v_phone, p_bmonth, p_bday, 'given')
    on conflict (qr_table_id, key_hash) do update set name = excluded.name, phone = excluded.phone, bday_month = excluded.bday_month,
      bday_day = excluded.bday_day, status = case when public.qr_guest_links.status = 'verified' and public.qr_guest_links.phone = excluded.phone then 'verified' else 'given' end,
      code_hash = null, code_expires = null, test_code = null, updated_at = now()
    returning * into l;
    v_gid := public.qr_guest_upsert(l, l.status = 'verified');
    update public.qr_guest_links set guest_id = v_gid where id = l.id;
    return jsonb_build_object('ok', true, 'status', l.status, 'done', true);
  end if;

  -- Same number already checked on this phone (page reloaded): nothing to send.
  if l.id is not null and l.status = 'verified' and l.phone = v_phone and l.updated_at > now() - interval '12 hours' then
    update public.qr_guest_links set name = v_name, bday_month = coalesce(p_bmonth, bday_month), bday_day = case when p_bmonth is null then bday_day else p_bday end, updated_at = now()
     where id = l.id returning * into l;
    perform public.qr_guest_upsert(l, true);
    return jsonb_build_object('ok', true, 'status', 'verified', 'done', true);
  end if;
  -- Limits.
  if l.last_send_at is not null and l.last_send_at > now() - interval '30 seconds' then
    return jsonb_build_object('ok', false, 'error', 'code_wait', 'wait', greatest(1, 30 - extract(epoch from now() - l.last_send_at)::int)); end if;
  if l.window_start is not null and l.window_start > now() - interval '15 minutes' and l.sends >= 3 then
    return jsonb_build_object('ok', false, 'error', 'too_many_codes'); end if;
  select count(*) into n from public.qr_guest_links where company_id = t.company_id and phone = v_phone and last_send_at > now() - interval '1 hour' and id is distinct from l.id;
  if n >= 4 then return jsonb_build_object('ok', false, 'error', 'too_many_codes'); end if;
  select coalesce(sum(case when window_start > now() - interval '1 hour' then sends else 0 end), 0) into n from public.qr_guest_links where company_id = t.company_id;
  if n >= 200 then return jsonb_build_object('ok', false, 'error', 'too_many_codes'); end if;

  -- 6 random digits from a random UUID (gen_random_uuid uses the system's strong random source).
  v_code := lpad(((('x' || substr(replace(gen_random_uuid()::text, '-', ''), 1, 12))::bit(48)::bigint) % 1000000)::text, 6, '0');
  insert into public.qr_guest_links (company_id, qr_table_id, key_hash, name, phone, bday_month, bday_day, status, code_hash, code_expires, code_tries, sends, window_start, last_send_at, test_code)
  values (t.company_id, t.id, p_key_hash, v_name, v_phone, p_bmonth, p_bday, 'code_sent', public.qr_sha(p_key_hash || ':' || v_code), now() + interval '10 minutes', 0, 1, now(), now(),
          case when coalesce(p_test, true) then v_code end)
  on conflict (qr_table_id, key_hash) do update set name = excluded.name, phone = excluded.phone, bday_month = excluded.bday_month, bday_day = excluded.bday_day,
    status = 'code_sent', code_hash = excluded.code_hash, code_expires = excluded.code_expires, code_tries = 0,
    sends = case when public.qr_guest_links.window_start is not null and public.qr_guest_links.window_start > now() - interval '15 minutes' then public.qr_guest_links.sends + 1 else 1 end,
    window_start = case when public.qr_guest_links.window_start is not null and public.qr_guest_links.window_start > now() - interval '15 minutes' then public.qr_guest_links.window_start else now() end,
    last_send_at = now(), test_code = excluded.test_code, updated_at = now()
  returning * into l;
  return jsonb_build_object('ok', true, 'status', 'code_sent', 'done', false, 'phone', v_phone, 'code', v_code, 'test', coalesce(p_test, true), 'shop', (select name from public.companies where id = t.company_id));
end $$;
revoke all on function public.qr_guest_give(text, text, text, text, int, int, boolean, boolean) from public, anon, authenticated;
grant execute on function public.qr_guest_give(text, text, text, text, int, int, boolean, boolean) to service_role;

-- The guest types the code. Right: the number is checked, the guest is saved, and (phone check on, table open)
-- the phone is allowed at once: no waiter tap needed.
create or replace function public.qr_guest_verify(p_token text, p_key_hash text, p_code text)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare t public.qr_tables; sh public.qr_shops; l public.qr_guest_links; s public.table_sessions; v_gid uuid;
begin
  select * into t from public.qr_tables where token = p_token and active;
  if not found then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  select * into sh from public.qr_shops where company_id = t.company_id;
  if sh.company_id is null or not sh.enabled then return jsonb_build_object('ok', false, 'error', 'off'); end if;
  perform pg_advisory_xact_lock(hashtextextended('kiro-guest:' || t.id::text || ':' || coalesce(p_key_hash, ''), 0));
  select * into l from public.qr_guest_links where qr_table_id = t.id and key_hash = coalesce(p_key_hash, '');
  if not found then return jsonb_build_object('ok', false, 'error', 'no_code'); end if;
  if l.status = 'verified' then return jsonb_build_object('ok', true, 'status', 'verified', 'done', true); end if;
  if l.status <> 'code_sent' or l.code_hash is null then return jsonb_build_object('ok', false, 'error', 'no_code'); end if;
  if l.code_expires < now() then return jsonb_build_object('ok', false, 'error', 'code_expired'); end if;
  if l.code_tries >= 5 then return jsonb_build_object('ok', false, 'error', 'too_many_tries'); end if;
  if coalesce(p_code, '') !~ '^[0-9]{6}$' or public.qr_sha(p_key_hash || ':' || p_code) <> l.code_hash then
    update public.qr_guest_links set code_tries = code_tries + 1, updated_at = now() where id = l.id returning * into l;
    if l.code_tries >= 5 then return jsonb_build_object('ok', false, 'error', 'too_many_tries'); end if;
    return jsonb_build_object('ok', false, 'error', 'wrong_code', 'left', 5 - l.code_tries);
  end if;
  update public.qr_guest_links set status = 'verified', code_hash = null, code_expires = null, test_code = null, updated_at = now() where id = l.id returning * into l;
  v_gid := public.qr_guest_upsert(l, true);
  update public.qr_guest_links set guest_id = v_gid where id = l.id;
  -- OTP is enough (owner 2 Jan 2027): a waiting phone at an OPEN table is allowed now.
  if sh.check_phones then
    perform pg_advisory_xact_lock(hashtextextended('kiro-session:' || t.id::text, 0));
    select * into s from public.table_sessions where qr_table_id = t.id and status = 'open';
    if found then
      update public.session_devices set status = 'allowed', decided_at = now(), decided_name = 'Phone number checked'
       where session_id = s.id and key_hash = p_key_hash and status = 'waiting';
      update public.table_sessions set last_activity = now() where id = s.id;
    end if;
  end if;
  return jsonb_build_object('ok', true, 'status', 'verified', 'done', true);
end $$;
revoke all on function public.qr_guest_verify(text, text, text) from public, anon, authenticated;
grant execute on function public.qr_guest_verify(text, text, text) to service_role;

-- Start ordering (0039), now also: the phone card shows the guest's first name and the last 4 digits, and a phone
-- whose number was checked by OTP joins an OPEN table as allowed (the first phone of a closed table still waits).
create or replace function public.qr_join(p_token text, p_key_hash text, p_label text)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare t public.qr_tables; sh public.qr_shops; s public.table_sessions; d public.session_devices; n int; l public.qr_guest_links; v_ok boolean;
        v_label text := left(nullif(btrim(regexp_replace(coalesce(p_label, ''), '[^A-Za-z0-9 .,()''/-]', '', 'g')), ''), 40);
begin
  if coalesce(p_key_hash, '') !~ '^[0-9a-f]{64}$' then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  select * into t from public.qr_tables where token = p_token and active;
  if not found then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  select * into sh from public.qr_shops where company_id = t.company_id;
  if sh.company_id is null or not sh.enabled or not public.company_active(t.company_id) or not public.plan_has(t.company_id, 'table_qr') then
    return jsonb_build_object('ok', false, 'error', 'off'); end if;
  if not sh.check_phones then return jsonb_build_object('ok', true, 'check', false); end if;
  l := public.qr_guest_link_of(t.id, p_key_hash);
  if sh.ask_guest and not public.qr_guest_done(sh, l) then return jsonb_build_object('ok', false, 'error', 'guest_details'); end if;
  if l.id is not null then v_label := left(split_part(l.name, ' ', 1), 28) || ' · ' || right(l.phone, 4); end if;
  v_ok := sh.ask_guest and sh.guest_otp and l.status = 'verified';   -- number checked: no waiter tap at an open table
  perform pg_advisory_xact_lock(hashtextextended('kiro-session:' || t.id::text, 0));
  perform public.qr_sessions_expire(t.company_id);
  select * into s from public.table_sessions where qr_table_id = t.id and status in ('requested', 'open');
  if found then
    select * into d from public.session_devices where session_id = s.id and key_hash = p_key_hash;
    if found then
      if d.status = 'ended' then
        update public.session_devices set status = 'waiting', requested_at = now(), last_seen_at = now() where id = d.id returning * into d;
      else
        update public.session_devices set last_seen_at = now() where id = d.id returning * into d;
      end if;
      if v_ok and s.status = 'open' and d.status = 'waiting' then
        update public.session_devices set status = 'allowed', decided_at = now(), decided_name = 'Phone number checked' where id = d.id returning * into d;
      end if;
      return jsonb_build_object('ok', true, 'check', true, 'session', s.status, 'device', d.status, 'again', true);
    end if;
    select count(*) into n from public.session_devices where session_id = s.id;
    if n >= 16 then return jsonb_build_object('ok', false, 'error', 'too_many_phones'); end if;
  end if;
  select count(*) into n from public.session_devices d2 join public.table_sessions s2 on s2.id = d2.session_id
   where s2.qr_table_id = t.id and d2.requested_at > now() - interval '10 minutes';
  if n >= 12 then return jsonb_build_object('ok', false, 'error', 'too_many_calls'); end if;
  select count(*) into n from public.session_devices where company_id = t.company_id and requested_at > now() - interval '1 hour';
  if n >= 300 then return jsonb_build_object('ok', false, 'error', 'too_many_calls'); end if;
  if s.id is null then
    insert into public.table_sessions (company_id, qr_table_id, table_id, table_name, status)
    values (t.company_id, t.id, t.table_id, t.name, 'requested') returning * into s;
  end if;
  if v_ok and s.status = 'open' then
    insert into public.session_devices (session_id, company_id, key_hash, label, status, decided_at, decided_name)
    values (s.id, t.company_id, p_key_hash, coalesce(v_label, 'A phone'), 'allowed', now(), 'Phone number checked') returning * into d;
    update public.table_sessions set last_activity = now() where id = s.id;
  else
    insert into public.session_devices (session_id, company_id, key_hash, label, status)
    values (s.id, t.company_id, p_key_hash, coalesce(v_label, 'A phone'), 'waiting') returning * into d;
  end if;
  return jsonb_build_object('ok', true, 'check', true, 'session', s.status, 'device', d.status, 'again', false);
end $$;
revoke all on function public.qr_join(text, text, text) from public, anon, authenticated;
grant execute on function public.qr_join(text, text, text) to service_role;

-- Place an order (0039), now also: with ask_guest on, only a phone that gave its details (and, with OTP on, checked
-- its number) may order; the order keeps guest_id. p_device_hash is the phone's secret, the same one used for details.
create or replace function public.qr_place(p_token text, p_lines jsonb, p_total bigint, p_note text, p_idem text, p_key_hash text, p_device_hash text)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare t public.qr_tables; sh public.qr_shops; g public.guest_orders; n int; s public.table_sessions; d public.session_devices; l public.qr_guest_links;
begin
  select * into t from public.qr_tables where token = p_token and active;
  if not found then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  select * into sh from public.qr_shops where company_id = t.company_id;
  if sh.company_id is null or not sh.enabled or not public.company_active(t.company_id) then return jsonb_build_object('ok', false, 'error', 'off'); end if;
  select * into g from public.guest_orders where company_id = t.company_id and idem = p_idem;
  if found then
    if g.key_hash <> p_key_hash then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
    return jsonb_build_object('ok', true, 'id', g.id, 'status', g.status, 'total_paise', g.total_paise, 'mode', g.mode, 'again', true);
  end if;
  if sh.ask_guest then
    l := public.qr_guest_link_of(t.id, p_device_hash);
    if not public.qr_guest_done(sh, l) then return jsonb_build_object('ok', false, 'error', 'guest_details'); end if;
  end if;
  if sh.check_phones then
    perform pg_advisory_xact_lock(hashtextextended('kiro-session:' || t.id::text, 0));
    perform public.qr_sessions_expire(t.company_id);
    select * into s from public.table_sessions where qr_table_id = t.id and status = 'open';
    if not found then return jsonb_build_object('ok', false, 'error', 'table_closed'); end if;
    select * into d from public.session_devices where session_id = s.id and key_hash = coalesce(p_device_hash, '');
    if not found or d.status <> 'allowed' then return jsonb_build_object('ok', false, 'error', 'phone_not_allowed'); end if;
  end if;
  select count(*) into n from public.guest_orders where qr_table_id = t.id and created_at > now() - interval '10 minutes';
  if n >= 15 then return jsonb_build_object('ok', false, 'error', 'too_many'); end if;
  select count(*) into n from public.guest_orders where company_id = t.company_id and created_at > now() - interval '1 hour';
  if n >= 300 then return jsonb_build_object('ok', false, 'error', 'too_many'); end if;
  insert into public.guest_orders (company_id, qr_table_id, table_id, table_name, lines, total_paise, mode, status, note, idem, key_hash, session_id, device_id, guest_id)
  values (t.company_id, t.id, t.table_id, t.name, p_lines, p_total, sh.mode,
          case when sh.mode = 'pay_first' then 'awaiting_payment' else 'placed' end, left(btrim(coalesce(p_note, '')), 200), p_idem, p_key_hash, s.id, d.id, l.guest_id)
  returning * into g;
  if d.id is not null then
    update public.session_devices set orders = orders + 1, last_seen_at = now() where id = d.id;
    update public.table_sessions set last_activity = now() where id = s.id;
  end if;
  return jsonb_build_object('ok', true, 'id', g.id, 'status', g.status, 'total_paise', g.total_paise, 'mode', g.mode);
end $$;
revoke all on function public.qr_place(text, jsonb, bigint, text, text, text, text) from public, anon, authenticated;
grant execute on function public.qr_place(text, jsonb, bigint, text, text, text, text) to service_role;

-- The table page learns what to ask (0039 plus ask_guest and guest_otp).
create or replace function public.qr_lookup(p_token text)
returns jsonb language plpgsql stable security definer set search_path = public, pg_temp as $$
declare t public.qr_tables; s public.qr_shops; c public.companies; v_provider text;
begin
  if coalesce(p_token, '') !~ '^[2-9A-HJ-NP-Z]{20}$' then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  select * into t from public.qr_tables where token = p_token and active;
  if not found then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  select * into s from public.qr_shops where company_id = t.company_id;
  select * into c from public.companies where id = t.company_id;
  if s.company_id is null or not s.enabled or not public.company_active(t.company_id) or not public.plan_has(t.company_id, 'table_qr') then
    return jsonb_build_object('ok', false, 'error', 'off', 'shop', c.name);
  end if;
  select provider into v_provider from public.shop_payment_accounts where company_id = t.company_id;
  return jsonb_build_object('ok', true, 'company_id', t.company_id, 'shop', c.name, 'qr_table_id', t.id, 'table_id', t.table_id,
    'table', t.name, 'area', t.area, 'mode', s.mode, 'menu', s.menu, 'provider', v_provider, 'check_phones', coalesce(s.check_phones, false),
    'ask_guest', coalesce(s.ask_guest, false), 'guest_otp', coalesce(s.ask_guest, false) and coalesce(s.guest_otp, false));
end $$;
revoke all on function public.qr_lookup(text) from public, anon, authenticated;
grant execute on function public.qr_lookup(text) to service_role;

-- ---------- Staff ----------
-- Owner or manager: ask guests for details; check numbers by OTP (OTP needs details on).
create or replace function public.qr_set_guest(p_company uuid, p_ask boolean, p_otp boolean)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare old public.qr_shops; v_ask boolean := coalesce(p_ask, false); v_otp boolean := coalesce(p_ask, false) and coalesce(p_otp, false);
begin
  if not coalesce(public.my_role_in(p_company) in ('owner', 'manager'), false) then raise exception 'not_allowed' using errcode = '42501'; end if;
  select * into old from public.qr_shops where company_id = p_company;
  if not found then raise exception 'invalid_input: switch on table QR ordering first' using errcode = '22023'; end if;
  update public.qr_shops set ask_guest = v_ask, guest_otp = v_otp where company_id = p_company;
  if old.ask_guest is distinct from v_ask then
    insert into public.audit_log (company_id, actor_user_id, action, detail) values (p_company, auth.uid(), 'QR guest details ' || case when v_ask then 'on' else 'off' end, ''); end if;
  if old.guest_otp is distinct from v_otp then
    insert into public.audit_log (company_id, actor_user_id, action, detail) values (p_company, auth.uid(), 'QR guest OTP ' || case when v_otp then 'on' else 'off' end, ''); end if;
  return jsonb_build_object('ok', true, 'askGuest', v_ask, 'guestOtp', v_otp);
end $$;
revoke all on function public.qr_set_guest(uuid, boolean, boolean) from public, anon;
grant execute on function public.qr_set_guest(uuid, boolean, boolean) to authenticated;

-- Test mode: codes waiting to be read out to guests (no SMS sent yet). Staff who get calls can see them.
create or replace function public.qr_guest_codes(p_company uuid)
returns jsonb language plpgsql stable security definer set search_path = public, pg_temp as $$
begin
  if not public.qr_call_role_ok(p_company) then raise exception 'not_allowed' using errcode = '42501'; end if;
  return jsonb_build_object('askGuest', coalesce((select ask_guest from public.qr_shops where company_id = p_company), false),
    'guestOtp', coalesce((select ask_guest and guest_otp from public.qr_shops where company_id = p_company), false),
    'codes', coalesce((select jsonb_agg(jsonb_build_object('id', l.id, 'tableName', t.name, 'name', split_part(l.name, ' ', 1), 'phoneEnd', right(l.phone, 4),
      'code', l.test_code, 'sentAt', l.last_send_at) order by l.last_send_at desc)
      from public.qr_guest_links l join public.qr_tables t on t.id = l.qr_table_id
      where l.company_id = p_company and l.status = 'code_sent' and l.test_code is not null and l.code_expires > now()), '[]'::jsonb));
end $$;
revoke all on function public.qr_guest_codes(uuid) from public, anon;
grant execute on function public.qr_guest_codes(uuid) to authenticated;

-- Owner or manager: the shop's guest list (newest visit first), with birthdays.
create or replace function public.qr_guests_list(p_company uuid)
returns jsonb language plpgsql stable security definer set search_path = public, pg_temp as $$
begin
  if not coalesce(public.my_role_in(p_company) in ('owner', 'manager'), false) then raise exception 'not_allowed' using errcode = '42501'; end if;
  return coalesce((select jsonb_agg(x order by x->>'lastSeen' desc) from (
    select jsonb_build_object('id', g.id, 'name', g.name, 'phone', g.phone, 'bdayMonth', g.bday_month, 'bdayDay', g.bday_day,
      'visits', g.visits, 'firstSeen', g.first_seen, 'lastSeen', g.last_seen, 'checked', g.verified_at is not null) as x
    from public.qr_guests g where g.company_id = p_company order by g.last_seen desc limit 2000) q), '[]'::jsonb);
end $$;
revoke all on function public.qr_guests_list(uuid) from public, anon;
grant execute on function public.qr_guests_list(uuid) to authenticated;

-- Owner or manager: remove a guest (their request to be forgotten). Orders keep their lines, without the guest.
create or replace function public.qr_guest_remove(p_company uuid, p_guest uuid)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare g public.qr_guests;
begin
  if not coalesce(public.my_role_in(p_company) in ('owner', 'manager'), false) then raise exception 'not_allowed' using errcode = '42501'; end if;
  select * into g from public.qr_guests where id = p_guest and company_id = p_company;
  if not found then raise exception 'invalid_input: guest not found' using errcode = '22023'; end if;
  delete from public.qr_guest_links where company_id = p_company and phone = g.phone;
  delete from public.qr_guests where id = g.id;
  insert into public.audit_log (company_id, actor_user_id, action, detail) values (p_company, auth.uid(), 'QR guest removed', left(g.name, 60));
  return jsonb_build_object('ok', true);
end $$;
revoke all on function public.qr_guest_remove(uuid, uuid) from public, anon;
grant execute on function public.qr_guest_remove(uuid, uuid) to authenticated;

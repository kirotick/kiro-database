-- 0030_biometric.sql  (KIRO, 29 Dec 2026). Safe to run twice.
-- Fingerprint and face machines send each punch to KIRO; KIRO turns punches into attendance (present + in/out times).
-- Owner decisions, 29 Dec 2026: ZKTeco family (eSSL, Realtime, Identix), Hikvision, any machine by file upload,
-- and others (Suprema, Mantra, ...) through one open punch API. A punch marks present and gives the in and out times.
-- How punches arrive (all through the Edge Function "bio", which alone may call bio_ingest):
--   ZKTeco family: the machine's own "cloud server" (ADMS / iclock) push. It names itself by its serial number.
--   Hikvision:     the machine's "HTTP listening" push to a URL that carries the machine's secret key.
--   Others:        POST with the serial number and secret key in headers.
--   File upload:   handled in the app; it never reaches this table.
-- Only the shop's owner or manager can add or remove a machine. A secret key is shown once and only its SHA-256 is kept.
-- Punches are kept per shop and person number; the same punch sent twice is stored once.
-- Needs 0007 (companies, staff, audit_log), 0029 (my_role_in with sessions).

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.bio_devices (
  id            uuid primary key default gen_random_uuid(),
  company_id    uuid not null references public.companies(id) on delete cascade,
  brand         text not null check (brand in ('zk', 'hik', 'api')),
  serial_no     text not null check (serial_no ~ '^[A-Za-z0-9._-]{3,40}$'),
  name          text not null check (char_length(name) between 1 and 60),
  key_hash      text check (key_hash is null or key_hash ~ '^[0-9a-f]{64}$'),
  tz_offset_min int  not null default 330 check (tz_offset_min between -720 and 840),
  active        boolean not null default true,
  punches       int  not null default 0,
  last_seen_at  timestamptz,
  created_at    timestamptz not null default now(),
  created_by    uuid,
  unique (brand, serial_no)
);
create index if not exists bio_devices_company on public.bio_devices (company_id);
alter table public.bio_devices enable row level security;   -- no policies: only the functions below
revoke all on public.bio_devices from public, anon, authenticated;

create table if not exists public.bio_punches (
  id          bigint generated always as identity primary key,
  company_id  uuid not null references public.companies(id) on delete cascade,
  device_id   uuid references public.bio_devices(id) on delete set null,
  person      text not null check (person ~ '^[A-Za-z0-9_-]{1,24}$'),
  punched_at  timestamptz not null,
  method      text check (method is null or method in ('finger', 'face', 'card', 'password', 'palm', 'other')),
  received_at timestamptz not null default now(),
  unique (company_id, person, punched_at)
);
create index if not exists bio_punches_company_id on public.bio_punches (company_id, id);
alter table public.bio_punches enable row level security;
revoke all on public.bio_punches from public, anon, authenticated;

-- ---------------------------------------------------------------- owner / manager: machines
create or replace function public.bio_need(p_company uuid, p_roles text[]) returns text
language plpgsql stable security definer set search_path = public, pg_temp as $$
declare r text := public.my_role_in(p_company);
begin
  if r is null or not (r = any (p_roles)) then raise exception 'not_allowed: only the owner or a manager can do this' using errcode = '42501'; end if;
  return r;
end $$;
revoke all on function public.bio_need(uuid, text[]) from public, anon, authenticated;

create or replace function public.bio_device_add(p_company uuid, p_brand text, p_serial text, p_name text, p_tz int default 330) returns jsonb
language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare v_key text; v_id uuid; v_serial text := upper(btrim(coalesce(p_serial, ''))); v_name text := btrim(coalesce(p_name, ''));
begin
  perform public.bio_need(p_company, array['owner', 'manager']);
  if p_brand is null or p_brand not in ('zk', 'hik', 'api') then raise exception 'invalid_input: brand' using errcode = '22023'; end if;
  if v_serial !~ '^[A-Z0-9._-]{3,40}$' then raise exception 'invalid_input: serial number (3 to 40 letters and numbers)' using errcode = '22023'; end if;
  if char_length(v_name) not between 1 and 60 or v_name ~ '[<>\u0000-\u001f]' then raise exception 'invalid_input: name' using errcode = '22023'; end if;
  if coalesce(p_tz, 330) not between -720 and 840 then raise exception 'invalid_input: time zone' using errcode = '22023'; end if;
  if (select count(*) from public.bio_devices where company_id = p_company) >= 20 then raise exception 'limit: at most 20 machines per shop' using errcode = '22023'; end if;
  if exists (select 1 from public.bio_devices where brand = p_brand and serial_no = v_serial) then
    raise exception 'serial_taken: this machine is already added to a KIRO shop' using errcode = '23505';
  end if;
  if p_brand in ('hik', 'api') then v_key := encode(gen_random_bytes(18), 'hex'); end if;
  insert into public.bio_devices (company_id, brand, serial_no, name, key_hash, tz_offset_min, created_by)
  values (p_company, p_brand, v_serial, v_name, case when v_key is null then null else encode(digest(v_key, 'sha256'), 'hex') end, coalesce(p_tz, 330), auth.uid())
  returning id into v_id;
  insert into public.audit_log (company_id, actor_user_id, action, detail) values (p_company, auth.uid(), 'Attendance machine added', v_name || ' (' || v_serial || ')');
  return jsonb_build_object('ok', true, 'id', v_id, 'serial_no', v_serial, 'key', v_key);   -- the key is shown this once
end $$;

create or replace function public.bio_device_list(p_company uuid) returns jsonb
language plpgsql stable security definer set search_path = public, pg_temp as $$
begin
  perform public.bio_need(p_company, array['owner', 'manager']);
  return coalesce((select jsonb_agg(jsonb_build_object('id', id, 'brand', brand, 'serial_no', serial_no, 'name', name, 'active', active,
            'punches', punches, 'last_seen_at', last_seen_at, 'tz_offset_min', tz_offset_min) order by created_at)
    from public.bio_devices where company_id = p_company), '[]'::jsonb);
end $$;

create or replace function public.bio_device_remove(p_company uuid, p_id uuid) returns jsonb
language plpgsql security definer set search_path = public, pg_temp as $$
declare v_name text;
begin
  perform public.bio_need(p_company, array['owner', 'manager']);
  delete from public.bio_devices where id = p_id and company_id = p_company returning name into v_name;
  if v_name is null then return jsonb_build_object('ok', false, 'reason', 'not_found'); end if;
  insert into public.audit_log (company_id, actor_user_id, action, detail) values (p_company, auth.uid(), 'Attendance machine removed', v_name);
  return jsonb_build_object('ok', true);
end $$;

-- The app fetches new punches (after the last id it has) and turns them into attendance.
create or replace function public.bio_punches_since(p_company uuid, p_after bigint default 0, p_limit int default 500) returns jsonb
language plpgsql stable security definer set search_path = public, pg_temp as $$
begin
  perform public.bio_need(p_company, array['owner', 'manager', 'cashier']);
  return coalesce((select jsonb_agg(jsonb_build_object('id', p.id, 'person', p.person, 'at', p.punched_at, 'method', p.method, 'machine', d.name) order by p.id)
    from (select * from public.bio_punches where company_id = p_company and id > coalesce(p_after, 0) order by id limit least(greatest(coalesce(p_limit, 500), 1), 1000)) p
    left join public.bio_devices d on d.id = p.device_id), '[]'::jsonb);
end $$;

-- ---------------------------------------------------------------- the Edge Function only
-- Is this machine known (and, for hik/api, is its key right)? Updates last seen. Returns its id and time zone.
create or replace function public.bio_check(p_brand text, p_serial text, p_key text default null) returns jsonb
language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare d public.bio_devices;
begin
  select * into d from public.bio_devices where brand = p_brand and serial_no = upper(btrim(coalesce(p_serial, ''))) and active;
  if d.id is null then return jsonb_build_object('ok', false, 'reason', 'unknown'); end if;
  if d.key_hash is not null and (p_key is null or encode(digest(p_key, 'sha256'), 'hex') <> d.key_hash) then
    return jsonb_build_object('ok', false, 'reason', 'key');
  end if;
  if d.last_seen_at is null or d.last_seen_at < now() - interval '1 minute' then update public.bio_devices set last_seen_at = now() where id = d.id; end if;
  return jsonb_build_object('ok', true, 'id', d.id, 'tz_offset_min', d.tz_offset_min);
end $$;
revoke all on function public.bio_check(text, text, text) from public, anon, authenticated;

-- p_rows: [{"person":"12","at":"2026-12-29T09:02:11+05:30","method":"finger"}, ...] (at most 1000)
create or replace function public.bio_ingest(p_brand text, p_serial text, p_key text, p_rows jsonb) returns jsonb
language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare chk jsonb := public.bio_check(p_brand, p_serial, p_key); d public.bio_devices; r jsonb; v_at timestamptz; v_n int := 0; v_bad int := 0; v_person text; v_method text;
begin
  if not (chk ->> 'ok')::boolean then return chk; end if;
  select * into d from public.bio_devices where id = (chk ->> 'id')::uuid;
  if jsonb_typeof(p_rows) <> 'array' or jsonb_array_length(p_rows) > 1000 then return jsonb_build_object('ok', false, 'reason', 'invalid'); end if;
  for r in select * from jsonb_array_elements(p_rows) loop
    v_person := btrim(coalesce(r ->> 'person', ''));
    v_method := case when r ->> 'method' in ('finger', 'face', 'card', 'password', 'palm') then r ->> 'method' else 'other' end;
    begin v_at := (r ->> 'at')::timestamptz; exception when others then v_at := null; end;
    if v_person !~ '^[A-Za-z0-9_-]{1,24}$' or v_at is null or v_at < now() - interval '400 days' or v_at > now() + interval '1 day' then v_bad := v_bad + 1; continue; end if;
    insert into public.bio_punches (company_id, device_id, person, punched_at, method) values (d.company_id, d.id, v_person, v_at, v_method)
    on conflict (company_id, person, punched_at) do nothing;
    if found then v_n := v_n + 1; end if;
  end loop;
  if v_n > 0 then update public.bio_devices set punches = punches + v_n, last_seen_at = now() where id = d.id; end if;
  return jsonb_build_object('ok', true, 'saved', v_n, 'skipped', v_bad, 'tz_offset_min', d.tz_offset_min);
end $$;
revoke all on function public.bio_ingest(text, text, text, jsonb) from public, anon, authenticated;

grant execute on function public.bio_device_add(uuid, text, text, text, int) to authenticated;
grant execute on function public.bio_device_list(uuid) to authenticated;
grant execute on function public.bio_device_remove(uuid, uuid) to authenticated;
grant execute on function public.bio_punches_since(uuid, bigint, int) to authenticated;
revoke all on function public.bio_device_add(uuid, text, text, text, int) from public, anon;
revoke all on function public.bio_device_list(uuid) from public, anon;
revoke all on function public.bio_device_remove(uuid, uuid) from public, anon;
revoke all on function public.bio_punches_since(uuid, bigint, int) from public, anon;
grant execute on function public.bio_check(text, text, text) to service_role;
grant execute on function public.bio_ingest(text, text, text, jsonb) to service_role;

-- 0016_account_deletion.sql  (KIRO, 24 Dec 2026)
-- Owner request 24 Dec 2026: get KIRO ready for the Apple App Store and Google Play.
--  * Apple 5.1.1(v): an app that lets people create an account must let them delete it from inside the app.
--  * Google Play User Data policy: an in-app way to ask for account deletion AND a public web page for it,
--    linked in Play Console. Deactivating or freezing an account does not count as deletion.
-- Design
--  * request_account_deletion(): from the app, signed in. A staff member's sign-in is removed AT ONCE (unlinked from the
--    shop, signed out). An owner's request covers the whole shop and is finished by the KIRO team within 30 days
--    (the owner may need tax and payment records first; nothing is lost by accident).
--  * web_request_account_deletion(): from www.kirobill.com/delete-account.html, no sign-in. Says nothing about whether
--    a shop or person exists. Rate-limited.
--  * admin_deletion_requests() / admin_finish_deletion(): founder or CEO, logged. Finishing deletes the shop (all its
--    rows go with it) and the sign-ins, then clears the contact details kept on the request.
-- Needs 0011 (portal_need, portal_log) and 0013 (shop_no). Safe to run twice.

create table if not exists public.account_deletion_requests (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  source text not null check (source in ('app','web')),
  scope text not null check (scope in ('shop','person','unknown')),
  user_id uuid references auth.users(id) on delete set null,
  company_id uuid references public.companies(id) on delete set null,
  shop_no text check (shop_no is null or shop_no ~ '^KR-[A-Z]{2}-[0-9]{5,}$'),
  contact text check (contact is null or char_length(contact) <= 120),
  reason text check (reason is null or char_length(reason) <= 300),
  status text not null default 'received' check (status in ('received','done','rejected')),
  due_by timestamptz not null default now() + interval '30 days',
  finished_at timestamptz,
  note text check (note is null or char_length(note) <= 300)
);
alter table public.account_deletion_requests enable row level security;
revoke all on public.account_deletion_requests from public, anon, authenticated;
create unique index if not exists account_deletion_one_open_per_user on public.account_deletion_requests (user_id) where status = 'received' and user_id is not null;
create index if not exists account_deletion_open on public.account_deletion_requests (created_at) where status = 'received';

-- The staff guard (0007) keeps one owner per shop and logs changes. When a whole shop is deleted, stand aside.
create or replace function public.tg_staff_guard() returns trigger
language plpgsql security definer set search_path = public, pg_temp as $$
declare v_cid uuid := coalesce(new.company_id, old.company_id); v_left int;
begin
  -- 0016: when the whole shop is deleted (account deletion), its people go with it; the shop row is already gone.
  if tg_op = 'DELETE' and not exists (select 1 from public.companies where id = old.company_id) then return old; end if;
  if tg_op = 'UPDATE' and new.company_id is distinct from old.company_id then
    raise exception 'not_allowed: staff cannot move to another shop' using errcode = '42501';
  end if;
  -- H2: a shop always keeps at least one active owner.
  if (tg_op = 'DELETE' and old.role = 'owner' and old.active)
     or (tg_op = 'UPDATE' and old.role = 'owner' and old.active and (new.role <> 'owner' or not new.active)) then
    select count(*) into v_left from public.staff where company_id = v_cid and role = 'owner' and active and id <> old.id;
    if v_left = 0 then raise exception 'last_owner: a shop must keep at least one owner' using errcode = '23514'; end if;
  end if;
  -- H3: every change is written to the audit log (never the PIN). Wrong-PIN counters alone are not logged.
  if tg_op = 'UPDATE' and new.role is not distinct from old.role and new.active is not distinct from old.active
     and new.name is not distinct from old.name and new.pin_hash is not distinct from old.pin_hash
     and not (new.pin_locked_until is distinct from old.pin_locked_until and new.pin_locked_until > now())
     and new.user_id is not distinct from old.user_id then
    return new;
  end if;
  insert into public.audit_log (company_id, actor_user_id, action, detail)
  values (v_cid, auth.uid(),
    case tg_op when 'INSERT' then 'Staff added' when 'DELETE' then 'Staff removed' else 'Staff changed' end,
    case tg_op
      when 'INSERT' then new.name || ' (' || new.role || ')'
      when 'DELETE' then old.name || ' (' || old.role || ')'
      else old.name || ': ' || concat_ws(', ',
        case when new.role is distinct from old.role then 'role ' || old.role || ' to ' || new.role end,
        case when new.active is distinct from old.active then case when new.active then 'turned on' else 'turned off' end end,
        case when new.name is distinct from old.name then 'name to ' || new.name end,
        case when new.pin_hash is distinct from old.pin_hash then 'PIN changed' end,
        case when new.pin_locked_until is distinct from old.pin_locked_until and new.pin_locked_until > now() then 'locked after wrong PINs' end,
        case when new.user_id is distinct from old.user_id then 'login linked' end) end);
  return coalesce(new, old);
end $$;

-- ---------- from the app ----------
create or replace function public.request_account_deletion(p_reason text default null)
returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v_uid uuid := auth.uid(); s record; v_id uuid; v_scope text; v_due timestamptz;
begin
  if v_uid is null then raise exception 'not_allowed: sign in first' using errcode = '42501'; end if;
  if exists (select 1 from public.platform_admins where user_id = v_uid) then
    raise exception 'not_allowed: KIRO team accounts are removed in the founder portal' using errcode = '42501';
  end if;
  select st.id, st.company_id, st.role, c.shop_no into s
    from public.staff st join public.companies c on c.id = st.company_id
   where st.user_id = v_uid and st.active order by (st.role = 'owner') desc, st.created_at limit 1;
  v_scope := case when s.role = 'owner' then 'shop' when s.id is not null then 'person' else 'person' end;

  select id, due_by into v_id, v_due from public.account_deletion_requests where user_id = v_uid and status = 'received';
  if v_id is null then
    insert into public.account_deletion_requests (source, scope, user_id, company_id, shop_no, reason)
    values ('app', v_scope, v_uid, s.company_id, s.shop_no, nullif(left(btrim(coalesce(p_reason, '')), 300), ''))
    returning id, due_by into v_id, v_due;
    if s.company_id is not null then
      insert into public.audit_log (company_id, actor_user_id, action, detail)
      values (s.company_id, v_uid, 'Account deletion asked', case v_scope when 'shop' then 'Owner asked to delete the shop and its data' else 'A team member deleted their KIRO sign-in' end);
    end if;
  end if;

  if v_scope = 'person' then
    -- A team member's own sign-in goes now: unlinked from the shop and signed out everywhere. Their name stays on old bills.
    update public.staff set user_id = null where user_id = v_uid;
    delete from auth.sessions where user_id = v_uid;
    delete from auth.users where id = v_uid;
    update public.account_deletion_requests set status = 'done', finished_at = now(), user_id = null, reason = null, note = 'Sign-in deleted at once' where id = v_id;
    return jsonb_build_object('id', v_id, 'scope', 'person', 'status', 'done');
  end if;
  return jsonb_build_object('id', v_id, 'scope', 'shop', 'status', 'received', 'due_by', v_due);
end $$;
revoke all on function public.request_account_deletion(text) from public, anon;
grant execute on function public.request_account_deletion(text) to authenticated;

-- ---------- from the public web page ----------
create or replace function public.web_request_account_deletion(p_contact text, p_shop_no text default null, p_reason text default null)
returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v_contact text := lower(btrim(coalesce(p_contact, ''))); v_shop text := upper(nullif(btrim(coalesce(p_shop_no, '')), '')); v_id uuid;
begin
  -- A phone number may come as +91 98765 43210, 098765-43210 or 9876543210: keep the 10 digits.
  if v_contact ~ '^[+0-9 ()-]{10,20}$' then
    v_contact := regexp_replace(v_contact, '[^0-9]', '', 'g');
    if char_length(v_contact) = 12 and left(v_contact, 2) = '91' then v_contact := substr(v_contact, 3);
    elsif char_length(v_contact) = 11 and left(v_contact, 1) = '0' then v_contact := substr(v_contact, 2); end if;
  end if;
  if not (v_contact ~ '^[6-9][0-9]{9}$' or v_contact ~ '^[^\s@]{1,64}@[^\s@]+\.[^\s@]{2,}$') or char_length(v_contact) > 120 then
    raise exception 'invalid_input: type the mobile number or email you use with KIRO' using errcode = '22023';
  end if;
  if v_shop is not null and v_shop !~ '^KR-[A-Z]{2}-[0-9]{5,}$' then
    raise exception 'invalid_input: the shop number looks like KR-IN-00001' using errcode = '22023';
  end if;
  if (select count(*) from public.account_deletion_requests where source = 'web' and contact = v_contact and created_at > now() - interval '1 day') >= 3
     or (select count(*) from public.account_deletion_requests where source = 'web' and created_at > now() - interval '1 hour') >= 300 then
    raise exception 'too_many: we already have your request; please wait a day' using errcode = '54000';
  end if;
  insert into public.account_deletion_requests (source, scope, shop_no, contact, reason)
  values ('web', 'unknown', v_shop, v_contact, nullif(left(btrim(coalesce(p_reason, '')), 300), ''))
  returning id into v_id;
  -- Same answer whether or not the shop or person exists.
  return jsonb_build_object('ok', true, 'ref', upper(left(replace(v_id::text, '-', ''), 8)), 'due_days', 30);
end $$;
revoke all on function public.web_request_account_deletion(text, text, text) from public;
grant execute on function public.web_request_account_deletion(text, text, text) to anon, authenticated;

-- ---------- KIRO team (founder portal) ----------
create or replace function public.admin_deletion_requests(p_status text default 'received')
returns table (id uuid, created_at timestamptz, source text, scope text, shop_no text, shop_name text, who text, contact text,
               reason text, status text, due_by timestamptz, finished_at timestamptz, note text)
language plpgsql security definer set search_path = public, pg_temp as $$
begin
  perform public.portal_need(array['founder','ceo']);
  perform public.portal_log('viewed deletion requests', '', coalesce(p_status, 'all'));
  return query
    select r.id, r.created_at, r.source, r.scope, coalesce(r.shop_no, c.shop_no), c.name, coalesce(u.email::text, u.phone::text), r.contact,
           r.reason, r.status, r.due_by, r.finished_at, r.note
      from public.account_deletion_requests r
      left join public.companies c on c.id = r.company_id
      left join auth.users u on u.id = r.user_id
     where p_status is null or r.status = p_status
     order by r.created_at;
end $$;

-- p_action 'delete': deletes the shop (p_company, or the one on the request) with all its rows, and the sign-ins of its
-- people; or, for a person-only request, that person's sign-in. 'reject': closes it (for example, not the real owner).
create or replace function public.admin_finish_deletion(p_id uuid, p_action text, p_reason text, p_company uuid default null)
returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare r public.account_deletion_requests; v_company uuid; v_users uuid[]; v_name text; v_shop text; n int := 0;
begin
  perform public.portal_need(array['founder','ceo']);
  if p_action not in ('delete','reject') then raise exception 'invalid_input: action must be delete or reject' using errcode = '22023'; end if;
  if char_length(btrim(coalesce(p_reason, ''))) < 3 then raise exception 'invalid_input: give a reason' using errcode = '22023'; end if;
  select * into r from public.account_deletion_requests where id = p_id for update;
  if not found then raise exception 'not_found: no such request' using errcode = 'P0002'; end if;
  if r.status <> 'received' then raise exception 'bad_state: this request is already closed' using errcode = '55000'; end if;

  if p_action = 'reject' then
    update public.account_deletion_requests set status = 'rejected', finished_at = now(), note = left(btrim(p_reason), 300), contact = null where id = p_id;
    perform public.portal_log('deletion request rejected', coalesce(r.shop_no, r.contact, p_id::text), btrim(p_reason));
    return jsonb_build_object('status', 'rejected');
  end if;

  v_company := coalesce(p_company, r.company_id, (select c.id from public.companies c where c.shop_no = r.shop_no));
  if v_company is not null then
    select c.name, c.shop_no into v_name, v_shop from public.companies c where c.id = v_company;
    if v_name is null then raise exception 'not_found: no such shop' using errcode = 'P0002'; end if;
    select coalesce(array_agg(st.user_id), '{}') into v_users from public.staff st
     where st.company_id = v_company and st.user_id is not null
       and not exists (select 1 from public.platform_admins pa where pa.user_id = st.user_id)
       and not exists (select 1 from public.staff o where o.user_id = st.user_id and o.company_id <> v_company);
    delete from public.companies where id = v_company;               -- every shop row is tied to the shop and goes with it
    delete from auth.sessions where user_id = any (v_users);
    delete from auth.users where id = any (v_users);
    get diagnostics n = row_count;
  elsif r.user_id is not null then
    if exists (select 1 from public.platform_admins where user_id = r.user_id) then raise exception 'not_allowed: KIRO team account' using errcode = '42501'; end if;
    update public.staff set user_id = null where user_id = r.user_id;
    delete from auth.sessions where user_id = r.user_id;
    delete from auth.users where id = r.user_id;
    get diagnostics n = row_count;
  else
    raise exception 'invalid_input: choose the shop to delete' using errcode = '22023';
  end if;

  update public.account_deletion_requests
     set status = 'done', finished_at = now(), company_id = null, user_id = null, contact = null, reason = null,
         note = left('Deleted' || coalesce(' shop ' || v_shop, '') || ', ' || n || ' sign-in(s). ' || btrim(p_reason), 300)
   where id = p_id;
  perform public.portal_log('deleted account data', coalesce(v_shop, r.shop_no, p_id::text), n || ' sign-in(s). ' || btrim(p_reason));
  return jsonb_build_object('status', 'done', 'shop_no', v_shop, 'sign_ins_deleted', n);
end $$;

do $$ declare f text; begin
  foreach f in array array['public.admin_deletion_requests(text)', 'public.admin_finish_deletion(uuid,text,text,uuid)'] loop
    execute 'revoke all on function ' || f || ' from public, anon';
    execute 'grant execute on function ' || f || ' to authenticated';
  end loop;
end $$;


-- =====================================================================================================
-- App review access (Apple 2.1, Google Play "App access"): reviewers must get into every screen without a
-- 15-minute QR. The KIRO team marks ONE shop as the review shop (made in the portal as "KIRO App Review") and makes
-- a review code for it: the same KIRO1:<shop number>:<32 letters> format, typed in the app, valid up to 30 days on
-- up to 25 devices. Each device becomes a separate "Reviewer device N" owner of that shop only. Real shops can never
-- get a review code: a shop that already has a linked device cannot become the review shop.
alter table public.companies add column if not exists review_shop boolean not null default false;
create table if not exists public.review_codes (
  id uuid primary key default gen_random_uuid(),
  company_id uuid not null references public.companies(id) on delete cascade,
  secret_hash bytea not null unique,
  expires_at timestamptz not null,
  max_uses integer not null check (max_uses between 1 and 25),
  uses integer not null default 0 check (uses >= 0),
  cancelled_at timestamptz,
  created_by uuid not null, created_at timestamptz not null default now()
);
alter table public.review_codes enable row level security;
revoke all on public.review_codes from public, anon, authenticated;

create or replace function public.admin_review_code(p_company uuid, p_days integer, p_reason text)
returns jsonb language plpgsql volatile security definer set search_path = public, extensions, pg_temp as $$
declare c public.companies; v_secret text; v_exp timestamptz;
begin
  perform public.portal_need(array['founder','ceo']);
  if char_length(btrim(coalesce(p_reason, ''))) < 3 then raise exception 'invalid_input: give a reason' using errcode = '22023'; end if;
  if p_days is null or p_days not between 1 and 30 then raise exception 'invalid_input: 1 to 30 days' using errcode = '22023'; end if;
  select * into c from public.companies where id = p_company for update;
  if not found then raise exception 'not_found: shop' using errcode = 'P0002'; end if;
  if not c.review_shop then
    if exists (select 1 from public.staff where company_id = p_company and user_id is not null) then
      raise exception 'not_allowed: this shop already has a linked device, so it is a real shop. Make a new shop named KIRO App Review' using errcode = '42501';
    end if;
    update public.companies set review_shop = true where id = p_company;
  end if;
  update public.review_codes set cancelled_at = now() where company_id = p_company and cancelled_at is null;   -- one live code at a time
  v_secret := translate(rtrim(encode(gen_random_bytes(24), 'base64'), '='), '+/', '-_');
  v_exp := now() + make_interval(days => p_days);
  insert into public.review_codes (company_id, secret_hash, expires_at, max_uses, created_by)
  values (p_company, digest(v_secret, 'sha256'), v_exp, 25, auth.uid());
  perform public.portal_log('review code made', c.shop_no, p_days || ' days, 25 devices. Reason: ' || left(btrim(p_reason), 200));
  return jsonb_build_object('shop_no', c.shop_no, 'expires_at', v_exp, 'max_devices', 25, 'code', 'KIRO1:' || c.shop_no || ':' || v_secret);
end $$;
create or replace function public.admin_review_code_cancel(p_company uuid, p_reason text)
returns void language plpgsql volatile security definer set search_path = public, pg_temp as $$
begin
  perform public.portal_need(array['founder','ceo']);
  update public.review_codes set cancelled_at = now() where company_id = p_company and cancelled_at is null;
  perform public.portal_log('review code cancelled', (select shop_no from public.companies where id = p_company), left(btrim(coalesce(p_reason, '')), 200));
end $$;
do $$ declare f text; begin
  foreach f in array array['public.admin_review_code(uuid,integer,text)', 'public.admin_review_code_cancel(uuid,text)'] loop
    execute 'revoke all on function ' || f || ' from public, anon';
    execute 'grant execute on function ' || f || ' to authenticated';
  end loop;
end $$;

-- The QR claim (0014) also accepts a review code.
create or replace function public.claim_device_invite(p_qr text) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions, pg_temp as $$
declare v_uid uuid := auth.uid(); m text[]; v_no text; v_secret text; inv public.device_invites; rc public.review_codes; s public.staff; n int;
begin
  if v_uid is null then raise exception 'not_signed_in' using errcode = '28000'; end if;
  m := regexp_match(coalesce(p_qr, ''), '^KIRO1:(KR-[A-Z]{2}-[0-9]{5,}):([A-Za-z0-9_-]{32})$');
  if m is null then raise exception 'invalid_qr: this is not a KIRO sign-in QR' using errcode = '22023'; end if;
  v_no := m[1]; v_secret := m[2];
  select count(*) into n from public.device_claim_failures where shop_no = v_no and at > now() - interval '15 minutes';
  if n >= 10 then return jsonb_build_object('ok', false, 'error', 'too_many_tries: wait 15 minutes, then ask KIRO for a new QR'); end if;
  if exists (select 1 from public.staff where user_id = v_uid) then raise exception 'already_linked: this device is already in a shop' using errcode = '23505'; end if;
  select i.* into inv from public.device_invites i join public.companies c on c.id = i.company_id
    where i.secret_hash = digest(v_secret, 'sha256') and c.shop_no = v_no
    for update of i;
  if not found then
    -- 0016: an App Store / Google Play review code for the KIRO review shop (many devices, up to 30 days).
    select r.* into rc from public.review_codes r join public.companies c on c.id = r.company_id
      where r.secret_hash = digest(v_secret, 'sha256') and c.shop_no = v_no and c.review_shop
      for update of r;
    if found and rc.cancelled_at is null and rc.expires_at > now() and rc.uses < rc.max_uses then
      update public.review_codes set uses = uses + 1 where id = rc.id;
      insert into public.staff (company_id, name, role, pin_hash, user_id)
      values (rc.company_id, 'Reviewer device ' || (rc.uses + 1), 'owner', crypt(encode(gen_random_bytes(16), 'hex'), gen_salt('bf')), v_uid)
      returning * into s;
      delete from public.device_claim_failures where shop_no = v_no;
      return jsonb_build_object('ok', true, 'company_id', s.company_id, 'shop_no', v_no, 'staff_id', s.id, 'name', s.name, 'role', s.role, 'review', true);
    end if;
  end if;
  if inv.id is null or inv.used_at is not null or inv.cancelled_at is not null or inv.expires_at < now() then
    insert into public.device_claim_failures (shop_no) values (v_no);
    return jsonb_build_object('ok', false, 'error', 'invalid_qr: this QR has expired or was already used. Ask KIRO for a new one');
  end if;
  select * into s from public.staff where id = inv.staff_id for update;
  if not s.active or s.user_id is not null then
    insert into public.device_claim_failures (shop_no) values (v_no);
    return jsonb_build_object('ok', false, 'error', 'invalid_qr: ask KIRO for a new QR');
  end if;
  update public.device_invites set used_at = now(), used_by = v_uid where id = inv.id;
  update public.staff set user_id = v_uid where id = s.id;
  delete from public.device_claim_failures where shop_no = v_no;
  return jsonb_build_object('ok', true, 'company_id', s.company_id, 'shop_no', v_no, 'staff_id', s.id, 'name', s.name, 'role', s.role);
end $$;
revoke all on function public.claim_device_invite(text) from public, anon;
grant execute on function public.claim_device_invite(text) to authenticated;

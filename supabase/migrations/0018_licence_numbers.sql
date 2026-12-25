-- 0018_licence_numbers.sql  (KIRO, 25 Dec 2026)
-- Owner request 25 Dec 2026: every shop gets a permanent 16-character licence number, shown next to the sign-in QR
-- in the founder portal, for records and support. Example: K7QX-M2PA-9RTD-4WZB.
--   * Letters and numbers from a 32-sign alphabet without look-alikes (no 0, 1, I, O), in 4 groups of 4.
--   * Random (pgcrypto), not counted, so one shop's number says nothing about another's. 32^16 = 2^80 possibilities.
--   * Given when the shop is created, never changed, never reused. Existing shops get one now.
--   * It is a record, NOT a password: it cannot sign anyone in. Sign-in stays the one-time QR.
-- Needs 0013 (shop numbers). Safe to run twice.

alter table public.companies add column if not exists licence_no text;
do $$ begin
  if not exists (select 1 from pg_constraint where conname = 'companies_licence_no_key') then
    alter table public.companies add constraint companies_licence_no_key unique (licence_no);
  end if;
  if not exists (select 1 from pg_constraint where conname = 'companies_licence_no_format') then
    alter table public.companies add constraint companies_licence_no_format
      check (licence_no is null or licence_no ~ '^[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}$');
  end if;
end $$;

-- A fresh random licence number not used by any shop (internal; called by the trigger only).
-- 256 is a multiple of 32, so "byte mod 32" picks every sign equally often.
create or replace function public.licence_no_new() returns text
language plpgsql volatile security definer set search_path = public, extensions, pg_temp as $$
declare b bytea; s text; tries int := 0;
begin
  loop
    b := gen_random_bytes(16); s := '';
    for i in 0..15 loop
      s := s || substr('23456789ABCDEFGHJKLMNPQRSTUVWXYZ', (get_byte(b, i) % 32) + 1, 1);
      if i in (3, 7, 11) then s := s || '-'; end if;
    end loop;
    exit when not exists (select 1 from public.companies where licence_no = s);
    tries := tries + 1;
    if tries > 20 then raise exception 'licence number: could not find a free one' using errcode = 'P0001'; end if;
  end loop;
  return s;
end $$;
revoke all on function public.licence_no_new() from public, anon, authenticated;

-- Give one to every new shop, and never let anyone change or remove it afterwards.
create or replace function public.tg_licence_no_guard() returns trigger
language plpgsql security definer set search_path = public, pg_temp as $$
begin
  if tg_op = 'INSERT' then
    new.licence_no := public.licence_no_new();
  elsif new.licence_no is distinct from old.licence_no then
    if old.licence_no is null then new.licence_no := public.licence_no_new();  -- backfill below
    else raise exception 'not_allowed: a licence number never changes' using errcode = '42501'; end if;
  end if;
  return new;
end $$;
revoke all on function public.tg_licence_no_guard() from public, anon, authenticated;
drop trigger if exists companies_licence_no on public.companies;
create trigger companies_licence_no before insert or update of licence_no on public.companies
  for each row execute function public.tg_licence_no_guard();

-- Existing shops get one now (the trigger replaces 'pending').
do $$ declare r record; begin
  for r in select id from public.companies where licence_no is null order by created_at, id loop
    update public.companies set licence_no = 'pending' where id = r.id;
  end loop;
end $$;
alter table public.companies alter column licence_no set not null;

-- Founder portal: the shop list now also returns the licence number (same rules as before: founder, CEO, CMO).
drop function if exists public.admin_list_shops();
create function public.admin_list_shops() returns table (
  company_id uuid, shop_no text, licence_no text, name text, country_code text, created_at timestamptz, plan_code text, status text,
  current_period_end timestamptz, outlets integer, owner_email text, staff_count bigint, bills_count bigint, last_sync timestamptz)
language plpgsql stable security definer set search_path = public, pg_temp as $$
declare r text := public.portal_need(array['founder','ceo','cmo']);
begin
  return query
  select c.id, c.shop_no, c.licence_no, c.name, c.country_code, c.created_at, s.plan_code, s.status, s.current_period_end, coalesce(s.outlets, 1),
    case when r = 'cmo' then null else
      (select st.email from public.staff st where st.company_id = c.id and st.role = 'owner' and st.active order by st.created_at limit 1) end,
    (select count(*) from public.staff st where st.company_id = c.id and st.active),
    (select count(*) from public.pos_records p where p.company_id = c.id and p.kind = 'order' and coalesce(p.data ->> 'invoiceNo', '') <> ''),
    (select max(p.updated_at) from public.pos_records p where p.company_id = c.id)
  from public.companies c left join public.subscriptions s on s.company_id = c.id
  order by c.created_at desc;
end $$;
revoke all on function public.admin_list_shops() from public, anon;
grant execute on function public.admin_list_shops() to authenticated;

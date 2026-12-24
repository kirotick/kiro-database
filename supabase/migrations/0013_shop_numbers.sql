-- 0013_shop_numbers.sql  (KIRO, 24 Dec 2026)
-- Owner request 24 Dec 2026: every shop gets a short, permanent KIRO number, so the team and the owner can find a
-- shop quickly ("my shop number is KR-IN-00042"). Format: KR-<country>-<5 digits>, counted separately per country,
-- given at sign-up. Shops that already exist get numbers in the order they joined.
-- The number never changes and is never reused, even if the shop is closed.
-- Needs 0011 (founder portal). Safe to run twice.

-- One counter per country. A row lock on the counter makes two sign-ups at the same moment get different numbers.
create table if not exists public.shop_number_counters (
  country_code text primary key check (country_code ~ '^[A-Z]{2}$'),
  last_no integer not null default 0 check (last_no >= 0)
);
alter table public.shop_number_counters enable row level security;  -- no policies: nobody reads it through the API
revoke all on table public.shop_number_counters from public, anon, authenticated;

alter table public.companies add column if not exists shop_no text;
do $$ begin
  if not exists (select 1 from pg_constraint where conname = 'companies_shop_no_key') then
    alter table public.companies add constraint companies_shop_no_key unique (shop_no);
  end if;
  if not exists (select 1 from pg_constraint where conname = 'companies_shop_no_format') then
    alter table public.companies add constraint companies_shop_no_format check (shop_no is null or shop_no ~ '^KR-[A-Z]{2}-[0-9]{5,}$');
  end if;
end $$;

-- Next number for a country (internal; called by the trigger only).
create or replace function public.shop_no_next(p_country text) returns text
language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare cc text := upper(coalesce(nullif(btrim(p_country), ''), 'IN')); n integer;
begin
  if cc !~ '^[A-Z]{2}$' then cc := 'XX'; end if;
  insert into public.shop_number_counters as c (country_code, last_no) values (cc, 1)
    on conflict (country_code) do update set last_no = c.last_no + 1
    returning last_no into n;
  return 'KR-' || cc || '-' || lpad(n::text, 5, '0');
end $$;
revoke all on function public.shop_no_next(text) from public, anon, authenticated;

-- Give a number to every new shop, and never let anyone change or remove it afterwards.
create or replace function public.tg_shop_no_guard() returns trigger
language plpgsql security definer set search_path = public, pg_temp as $$
begin
  if tg_op = 'INSERT' then
    new.shop_no := public.shop_no_next(new.country_code);
  elsif new.shop_no is distinct from old.shop_no then
    if old.shop_no is null then new.shop_no := public.shop_no_next(new.country_code);  -- backfill below
    else raise exception 'not_allowed: a shop number never changes' using errcode = '42501'; end if;
  end if;
  return new;
end $$;
revoke all on function public.tg_shop_no_guard() from public, anon, authenticated;
drop trigger if exists companies_shop_no on public.companies;
create trigger companies_shop_no before insert or update of shop_no on public.companies
  for each row execute function public.tg_shop_no_guard();

-- Existing shops: number them in the order they joined (oldest first), one country at a time.
do $$ declare r record; begin
  for r in select id from public.companies where shop_no is null order by created_at, id loop
    update public.companies set shop_no = 'pending' where id = r.id;  -- the trigger replaces 'pending' with the next number
  end loop;
end $$;
alter table public.companies alter column shop_no set not null;

-- Founder portal: the shop list now shows the number, and the search finds shops by it.
drop function if exists public.admin_list_shops();
create function public.admin_list_shops() returns table (
  company_id uuid, shop_no text, name text, country_code text, created_at timestamptz, plan_code text, status text,
  current_period_end timestamptz, outlets integer, owner_email text, staff_count bigint, bills_count bigint, last_sync timestamptz)
language plpgsql stable security definer set search_path = public, pg_temp as $$
declare r text := public.portal_need(array['founder','ceo','cmo']);
begin
  return query
  select c.id, c.shop_no, c.name, c.country_code, c.created_at, s.plan_code, s.status, s.current_period_end, coalesce(s.outlets, 1),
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

-- Accounts list: the shop number beside each owner and manager, and searchable.
drop function if exists public.admin_accounts(text);
create function public.admin_accounts(p_search text default '') returns table (
  user_id uuid, company_id uuid, shop_no text, shop text, person text, role text, email text, phone text,
  created_at timestamptz, last_sign_in_at timestamptz, email_confirmed boolean, locked boolean)
language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare q text := lower(btrim(coalesce(p_search, '')));
begin
  perform public.portal_need(array['founder','ceo']);
  if char_length(q) > 80 then raise exception 'invalid_input: search is too long' using errcode = '22023'; end if;
  perform public.portal_log('viewed accounts', '', case when q = '' then 'all' else 'search: ' || q end);
  return query
  select u.id, st.company_id, c.shop_no, c.name, st.name, st.role, u.email::text, u.phone::text, u.created_at, u.last_sign_in_at,
         u.email_confirmed_at is not null, coalesce(u.banned_until > now(), false)
  from public.staff st join auth.users u on u.id = st.user_id join public.companies c on c.id = st.company_id
  where st.active and st.role in ('owner','manager')
    and (q = '' or lower(coalesce(u.email, '')) like '%' || q || '%' or lower(c.name) like '%' || q || '%' or lower(st.name) like '%' || q || '%'
         or coalesce(u.phone, '') like '%' || q || '%' or lower(c.shop_no) like '%' || q || '%')
  order by u.last_sign_in_at desc nulls last limit 500;
end $$;
revoke all on function public.admin_accounts(text) from public, anon;
grant execute on function public.admin_accounts(text) to authenticated;

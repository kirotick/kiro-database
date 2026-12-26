-- Local stand-in for the parts of the live kiro-pos Supabase database that migration 0007 touches.
-- Copied from the live definitions on 15 Dec 2026 (tables, policies, helper functions, grants).
-- Supabase pieces (auth schema, roles, extensions schema) are minimal stubs.
\set ON_ERROR_STOP on
drop schema if exists public cascade; create schema public;
drop schema if exists auth cascade; create schema auth;
drop schema if exists extensions cascade; create schema extensions;
create extension if not exists pgcrypto with schema extensions;

do $$ begin
  if not exists (select 1 from pg_roles where rolname = 'anon') then create role anon nologin; end if;
  if not exists (select 1 from pg_roles where rolname = 'authenticated') then create role authenticated nologin; end if;
  if not exists (select 1 from pg_roles where rolname = 'service_role') then create role service_role nologin bypassrls; end if;
end $$;
grant usage on schema public, auth, extensions to anon, authenticated, service_role;
grant all on all functions in schema extensions to anon, authenticated, service_role;

create table auth.users (id uuid primary key, email text, email_confirmed_at timestamptz, phone text,
  created_at timestamptz default now(), last_sign_in_at timestamptz, banned_until timestamptz,
  phone_confirmed_at timestamptz, is_anonymous boolean not null default false);   -- same columns as live auth.users
create table auth.sessions (id uuid primary key default gen_random_uuid(), user_id uuid not null, created_at timestamptz default now());
create function auth.jwt() returns jsonb language sql stable as $$ select coalesce(nullif(current_setting('request.jwt.claims', true), ''), '{}')::jsonb $$;
create function auth.uid() returns uuid language sql stable as $$ select nullif(auth.jwt() ->> 'sub', '')::uuid $$;
grant select on auth.users to service_role;

create table public.plans (code text primary key, name text not null, price_paise_monthly integer not null check (price_paise_monthly >= 0), max_counters integer not null check (max_counters > 0), is_placeholder boolean not null default true);
insert into public.plans values ('free','Free',0,1,true),('starter','Starter',49900,3,true),('pro','Pro',99900,10,true),('basic','Basic',0,3,true);

create table public.companies (
  id uuid primary key default gen_random_uuid(), name text not null check (char_length(name) between 1 and 80),
  gstin text, fssai text, created_at timestamptz not null default now(), country_code text not null default 'IN',
  updated_at timestamptz not null default now());
create table public.subscriptions (
  company_id uuid primary key references public.companies(id) on delete cascade, plan_code text not null references public.plans(code),
  status text not null default 'trial' check (status in ('trial','active','past_due','cancelled','incomplete','pending_activation','halted','paused','expired')),
  current_period_end timestamptz not null, updated_at timestamptz not null default now(), payment_gateway text, gateway_subscription_id text,
  trial_ends_at timestamptz, status_changed_at timestamptz not null default now());
create table public.staff (
  id uuid primary key default gen_random_uuid(), company_id uuid not null references public.companies(id) on delete cascade,
  user_id uuid unique references auth.users(id) on delete set null, mobile text check (mobile is null or mobile ~ '^[6-9][0-9]{9}$'),
  name text not null check (char_length(name) between 1 and 40),
  role text not null check (role in ('owner','manager','cashier','waiter','kitchen')), active boolean not null default true,
  created_at timestamptz not null default now(), email text,
  constraint staff_has_contact check (mobile is not null or email is not null),
  unique (company_id, mobile));
create unique index staff_email_unique on public.staff (lower(email)) where email is not null;
create table public.platform_admins (user_id uuid primary key references auth.users(id) on delete cascade);
create table public.audit_log (id uuid primary key default gen_random_uuid(), company_id uuid references public.companies(id) on delete cascade,
  actor_user_id uuid, action text not null, detail text not null default '', at timestamptz not null default now());
create table public.subscription_payments (id bigint generated always as identity primary key, company_id uuid, payment_gateway text,
  gateway_payment_id text, amount_minor bigint, currency_code text, paid_at timestamptz);   -- live columns (0005)
create table public.trial_claims (user_id uuid primary key, company_id uuid, claimed_at timestamptz not null default now());

create function public.my_company_ids() returns setof uuid language sql stable security definer set search_path = public as $$
  select company_id from public.staff where user_id = auth.uid() and active $$;
create function public.is_manager_of(cid uuid) returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.staff where user_id = auth.uid() and company_id = cid and active and role in ('owner','manager')) $$;
create function public.is_platform_admin() returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.platform_admins where user_id = auth.uid()) $$;
create function public.my_role_in(p_company uuid) returns text language sql stable security definer set search_path = public, pg_temp as $$
  select role from public.staff where user_id = auth.uid() and company_id = p_company and active limit 1 $$;
create function public.company_active(cid uuid) returns boolean language sql stable security definer set search_path = public, pg_temp as $$
  select exists (select 1 from public.subscriptions s where s.company_id = cid and (
       (s.status in ('trial','active') and s.current_period_end > now())
    or (s.status = 'cancelled' and s.current_period_end > now()))) $$;
create function public.claim_staff() returns integer language plpgsql security definer set search_path = public as $$
declare n integer;
begin
  update public.staff set user_id = auth.uid()
    where user_id is null
      and (mobile = right(coalesce(auth.jwt() ->> 'phone', ''), 10)
           or (email is not null and lower(email) = lower(coalesce(auth.jwt() ->> 'email', ''))));
  get diagnostics n = row_count;
  return n;
end $$;

alter table public.companies enable row level security;
alter table public.subscriptions enable row level security;
alter table public.staff enable row level security;
alter table public.platform_admins enable row level security;
alter table public.audit_log enable row level security;
alter table public.plans enable row level security;
alter table public.trial_claims enable row level security;
create policy audit_read on public.audit_log for select to authenticated using (is_manager_of(company_id) or is_platform_admin());
create policy companies_read on public.companies for select to authenticated using (((id in (select my_company_ids())) and company_active(id)) or is_platform_admin());
create policy companies_update_owner on public.companies for update to authenticated using (is_manager_of(id)) with check (is_manager_of(id));
create policy plans_read on public.plans for select to authenticated using (true);
create policy admins_self on public.platform_admins for select to authenticated using (user_id = auth.uid());
create policy staff_manage on public.staff for all to authenticated using (is_manager_of(company_id)) with check (is_manager_of(company_id));
create policy staff_read on public.staff for select to authenticated using (((company_id in (select my_company_ids())) and company_active(company_id)) or is_platform_admin());
create policy subs_admin_write on public.subscriptions for all to authenticated using (is_platform_admin()) with check (is_platform_admin());
create policy subs_read on public.subscriptions for select to authenticated using ((company_id in (select my_company_ids())) or is_platform_admin());

grant select, insert, update, delete on public.staff, public.companies, public.subscriptions to authenticated;
grant select on public.audit_log, public.plans, public.platform_admins to authenticated;
grant execute on all functions in schema public to authenticated;

-- Stand-ins for the live pieces migration 0010 (3-day trial signup) uses, from 0005_global_foundation (17 Dec 2026).
alter table public.companies add column if not exists outlet_type text, add column if not exists currency_code text,
  add column if not exists currency_minor_unit smallint, add column if not exists currency_symbol text, add column if not exists locale text,
  add column if not exists timezone text, add column if not exists date_format text, add column if not exists tax_system text,
  add column if not exists tax_label text, add column if not exists prices_include_tax boolean, add column if not exists receipt_title text;
alter table public.subscriptions add column if not exists trial_ends_at timestamptz;
create table if not exists public.country_defaults (country_code text primary key, currency_code text, currency_minor_unit smallint,
  currency_symbol text, locale text, default_timezone text, date_format text, tax_system text, tax_label text, prices_include_tax boolean,
  receipt_title text, default_taxes jsonb not null default '[]'::jsonb);
create table if not exists public.tax_rates (id uuid primary key default gen_random_uuid(), company_id uuid, name text, rate_bp integer,
  components jsonb, is_default boolean);
create or replace function public.taxes_total_bp(t jsonb) returns integer language sql immutable as $$
  select coalesce(sum((x ->> 'bp')::int), 0)::int from jsonb_array_elements(coalesce(t, '[]'::jsonb)) x $$;
create or replace function public.create_company(p_name text, p_gstin text, p_fssai text) returns uuid language sql as $$ select null::uuid $$;   -- the old v1 signup that 0010 closes
-- Older cloud tables, with their live rules as of 26 Dec 2026 (company_id is what the rules check). 0022 tightens the inserts.
create table if not exists public.bills (id uuid primary key default gen_random_uuid(), company_id uuid not null references public.companies(id), total_paise bigint not null default 0);
create table if not exists public.bill_lines (id uuid primary key default gen_random_uuid(), company_id uuid not null references public.companies(id), name text);
create table if not exists public.payments (id uuid primary key default gen_random_uuid(), company_id uuid not null references public.companies(id), amount_paise bigint not null default 0);
create table if not exists public.customers (id uuid primary key default gen_random_uuid(), company_id uuid not null references public.companies(id), name text);
create table if not exists public.expenses (id uuid primary key default gen_random_uuid(), company_id uuid not null references public.companies(id), amount_paise bigint not null default 0);
create table if not exists public.stock_movements (id uuid primary key default gen_random_uuid(), company_id uuid not null references public.companies(id), qty numeric not null default 0);
do $$ declare t text; begin
  foreach t in array array['bills','bill_lines','payments','customers','expenses','stock_movements'] loop
    execute format('alter table public.%I enable row level security', t);
    execute format('grant select, insert, update on public.%I to authenticated', t);
    execute format('create policy %I on public.%I for select to authenticated using ((company_id in (select my_company_ids())) and company_active(company_id))', t || '_read', t);
  end loop; end $$;
create policy bills_insert on public.bills for insert to authenticated with check ((company_id in (select my_company_ids())) and company_active(company_id));
create policy bill_lines_insert on public.bill_lines for insert to authenticated with check ((company_id in (select my_company_ids())) and company_active(company_id));
create policy payments_insert on public.payments for insert to authenticated with check ((company_id in (select my_company_ids())) and company_active(company_id));
create policy customers_insert on public.customers for insert to authenticated with check ((company_id in (select my_company_ids())) and company_active(company_id));
create policy customers_update on public.customers for update to authenticated using ((company_id in (select my_company_ids())) and company_active(company_id)) with check ((company_id in (select my_company_ids())) and company_active(company_id));
create policy expenses_insert on public.expenses for insert to authenticated with check ((company_id in (select my_company_ids())) and company_active(company_id));
create policy stock_insert on public.stock_movements for insert to authenticated with check ((company_id in (select my_company_ids())) and company_active(company_id));

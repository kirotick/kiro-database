-- 0028: live sync between a shop's devices (owner report 29 Dec 2026: four devices on one owner login did not keep up).
-- The devices already save through pos_push / pos_pull (0024). Now, the moment one device saves, it sends a small
-- "changed" message on the shop's own live channel ("kiro-shop:<shop id>", Supabase Realtime, private), and the other
-- devices fetch at once instead of waiting up to 20 seconds. The message carries no shop data, only "something changed".
-- Only signed-in people of that shop (owner, manager, cashier, a linked device) may listen to or send on its channel.
-- Safe to run twice. On a database without Realtime (local tests) only the check function is made.

create or replace function public.kiro_topic_ok(p_topic text) returns boolean
language plpgsql stable security definer set search_path = public, pg_temp as $$
declare cid uuid;
begin
  if p_topic is null or p_topic !~ '^kiro-shop:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' then return false; end if;
  cid := substring(p_topic from 11)::uuid;
  return public.my_role_in(cid) is not null;
end $$;
revoke all on function public.kiro_topic_ok(text) from public, anon;
grant execute on function public.kiro_topic_ok(text) to authenticated;

do $$ begin
  if to_regclass('realtime.messages') is not null then
    execute 'drop policy if exists kiro_shop_listen on realtime.messages';
    execute 'drop policy if exists kiro_shop_send on realtime.messages';
    execute $p$create policy kiro_shop_listen on realtime.messages for select to authenticated
      using (realtime.messages.extension in ('broadcast', 'presence') and public.kiro_topic_ok(realtime.topic()))$p$;
    execute $p$create policy kiro_shop_send on realtime.messages for insert to authenticated
      with check (realtime.messages.extension in ('broadcast', 'presence') and public.kiro_topic_ok(realtime.topic()))$p$;
  end if;
end $$;

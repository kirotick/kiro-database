-- 0008: trigger functions are never called through the API (advisor finding after 0007).
revoke execute on function public.tg_staff_guard(), public.tg_pos_history() from public, anon, authenticated;

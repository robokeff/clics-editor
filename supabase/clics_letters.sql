-- צורות האותיות והספרות של עורך קליקס, שהמנהל שומר לכולם.
-- מריצים אחרי clics_entry.sql: סיסמת הניהול, והנעילה אחרי 8 טעויות, משותפות לשניהם.
-- שורה לכל אות ששונתה (לכל היותר 63). shape: שש שורות מלמעלה למטה, 1 = קובייה, / בין השורות.

create table if not exists public.clics_letters (
  ch text primary key check (ch ~ '^[א-תA-Z0-9]$'),
  shape text not null check (shape ~ '^[01]{1,8}(/[01]{1,8}){5}$')
);
alter table public.clics_letters enable row level security;   -- אין הרשאות ישירות: רק דרך הפונקציות
revoke all on public.clics_letters from public, anon, authenticated;

-- בדיקת סיסמת הניהול. פנימית: אין לה הרשאת הרצה מבחוץ. 'ok', 'wrong', 'locked' או 'bad_admin'.
-- אם עוד לא נבחרה סיסמה, זו שנשלחה נקבעת, כמו בקוד התלמידים.
create or replace function public.clics_admin_check(p_admin text) returns text
language plpgsql security definer set search_path = '' as $$
declare r public.clics_entry;
begin
  select * into r from public.clics_entry for update;
  if r.admin_locked_until > now() then return 'locked'; end if;
  if p_admin is null or length(p_admin) < 8 or octet_length(p_admin) > 72 then
    return case when r.admin_hash is null then 'bad_admin' else 'wrong' end;
  end if;
  if r.admin_hash is null then
    update public.clics_entry set admin_hash = extensions.crypt(p_admin, extensions.gen_salt('bf', 8));
  elsif extensions.crypt(p_admin, r.admin_hash) <> r.admin_hash then
    update public.clics_entry set
      admin_fails = case when admin_fails >= 7 then 0 else admin_fails + 1 end,
      admin_locked_until = case when admin_fails >= 7 then now() + interval '15 minutes' end;
    return 'wrong';
  else
    update public.clics_entry set admin_fails = 0, admin_locked_until = null;
  end if;
  return 'ok';
end $$;

-- כל הצורות שנשמרו: {"א": "0110/...", ...}
create or replace function public.clics_letters_get() returns jsonb
language sql stable security definer set search_path = '' as $$
  select coalesce(jsonb_object_agg(ch, shape), '{}'::jsonb) from public.clics_letters;
$$;

-- שמירה לכולם: {"א": "0110/...", "ב": null}. null מחזיר את האות לצורה המקורית של האתר.
create or replace function public.clics_letters_set(p_admin text, p_letters jsonb) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare s text;
begin
  if p_letters is null or jsonb_typeof(p_letters) <> 'object' or exists (
    select 1 from jsonb_each(p_letters) e where e.key !~ '^[א-תA-Z0-9]$' or not (
      e.value = 'null'::jsonb or
      (jsonb_typeof(e.value) = 'string' and (e.value #>> '{}') ~ '^[01]{1,8}(/[01]{1,8}){5}$'))
  ) then return jsonb_build_object('state', 'bad_letters'); end if;
  s := public.clics_admin_check(p_admin);
  if s <> 'ok' then return jsonb_build_object('state', s); end if;
  delete from public.clics_letters where ch in (select key from jsonb_each(p_letters) where value = 'null'::jsonb);
  insert into public.clics_letters (ch, shape)
    select key, value #>> '{}' from jsonb_each(p_letters) where value <> 'null'::jsonb
    on conflict (ch) do update set shape = excluded.shape;
  return jsonb_build_object('state', 'ok', 'letters', public.clics_letters_get());
end $$;

revoke all on function public.clics_admin_check(text) from public, anon, authenticated;
revoke all on function public.clics_letters_get(), public.clics_letters_set(text, jsonb) from public;
grant execute on function public.clics_letters_get(), public.clics_letters_set(text, jsonb) to anon, authenticated;

-- צורות האותיות והספרות של עורך קליקס, שהמנהל שומר לכולם.
-- מריצים אחרי clics_entry.sql: שם נמצאת clics_admin_check, שבודקת את סיסמת הניהול המשותפת.
-- שורה לכל אות ששונתה (לכל היותר 63). shape: שש או שבע שורות מלמעלה למטה, 1 = קובייה, / בין השורות.
-- אפשר להריץ שוב: האותיות שכבר נשמרו נשארות.

create table if not exists public.clics_letters (
  ch text primary key check (ch ~ '^[א-תA-Z0-9]$'),
  shape text not null
);
alter table public.clics_letters drop constraint if exists clics_letters_shape_check;
alter table public.clics_letters add constraint clics_letters_shape_check check (shape ~ '^[01]{1,8}(/[01]{1,8}){5,6}$');
alter table public.clics_letters enable row level security;   -- אין הרשאות ישירות: רק דרך הפונקציות
revoke all on public.clics_letters from public, anon, authenticated;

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
      (jsonb_typeof(e.value) = 'string' and (e.value #>> '{}') ~ '^[01]{1,8}(/[01]{1,8}){5,6}$'))
  ) then return jsonb_build_object('state', 'bad_letters'); end if;
  s := public.clics_admin_check(p_admin);
  if s <> 'ok' then return jsonb_build_object('state', s); end if;
  delete from public.clics_letters where ch in (select key from jsonb_each(p_letters) where value = 'null'::jsonb);
  insert into public.clics_letters (ch, shape)
    select key, value #>> '{}' from jsonb_each(p_letters) where value <> 'null'::jsonb
    on conflict (ch) do update set shape = excluded.shape;
  return jsonb_build_object('state', 'ok', 'letters', public.clics_letters_get());
end $$;

revoke all on function public.clics_letters_get(), public.clics_letters_set(text, jsonb) from public;
grant execute on function public.clics_letters_get(), public.clics_letters_set(text, jsonb) to anon, authenticated;

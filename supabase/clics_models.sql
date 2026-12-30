-- דגמי הגלריה שהמנהל של עורך קליקס ערך ושמר לכולם.
-- מריצים אחרי clics_entry.sql: שם נמצאת clics_admin_check, שבודקת את סיסמת הניהול המשותפת.
-- שורה לכל דגם שנערך. key: סוג ומזהה, כמו pixel:rocket. model: { board, model3d, thumb }.
-- אפשר להריץ שוב: הדגמים שכבר נשמרו נשארים.

create table if not exists public.clics_models (
  key text primary key check (key ~ '^(model3d|lesson|pixel|template|design|home):[A-Za-z0-9_-]{1,60}$'),
  model jsonb not null check (jsonb_typeof(model) = 'object')
);
alter table public.clics_models enable row level security;   -- אין הרשאות ישירות: רק דרך הפונקציות
revoke all on public.clics_models from public, anon, authenticated;

-- כל הדגמים שנשמרו: {"pixel:rocket": {...}, ...}
create or replace function public.clics_models_get() returns jsonb
language sql stable security definer set search_path = '' as $$
  select coalesce(jsonb_object_agg(key, model), '{}'::jsonb) from public.clics_models;
$$;

-- שמירה לכולם: {"pixel:rocket": {...}, "home:car": null}. null מחזיר את הדגם המקורי של האתר.
-- דגם אחד: עד 300,000 תווים.
create or replace function public.clics_models_set(p_admin text, p_models jsonb) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare s text;
begin
  if p_models is null or jsonb_typeof(p_models) <> 'object' then return jsonb_build_object('state', 'bad_models'); end if;
  if exists (
    select 1 from jsonb_each(p_models) e
    where e.key !~ '^(model3d|lesson|pixel|template|design|home):[A-Za-z0-9_-]{1,60}$'
      or not (e.value = 'null'::jsonb or
        (jsonb_typeof(e.value) = 'object' and jsonb_typeof(e.value -> 'board') = 'object' and length(e.value::text) <= 300000))
  ) then return jsonb_build_object('state', 'bad_models'); end if;
  s := public.clics_admin_check(p_admin);
  if s <> 'ok' then return jsonb_build_object('state', s); end if;
  delete from public.clics_models where key in (select e.key from jsonb_each(p_models) e where e.value = 'null'::jsonb);
  insert into public.clics_models (key, model)
    select e.key, e.value from jsonb_each(p_models) e where e.value <> 'null'::jsonb
    on conflict (key) do update set model = excluded.model;
  return jsonb_build_object('state', 'ok', 'models', public.clics_models_get());
end $$;

revoke all on function public.clics_models_get(), public.clics_models_set(text, jsonb) from public;
grant execute on function public.clics_models_get(), public.clics_models_set(text, jsonb) to anon, authenticated;

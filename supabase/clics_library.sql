-- המאגר המשותף של קליקסכיף ושל Aikeff: מנגינות וציורים למסך הלד.
-- מריצים אחרי clics_entry.sql: שם נמצאת clics_admin_check, שבודקת את סיסמת הניהול המשותפת.
-- כל אחד קורא. הוספה, החלפה ומחיקה רק עם סיסמת הניהול.
-- item: בדיוק הפורמט של האפליקציה, robokeff-melody או robokeff-led-drawing.
-- אפשר להריץ שוב: מה שכבר נשמר נשאר.

create table if not exists public.clics_library (
  kind text not null check (kind in ('melody', 'drawing')),
  name text not null check (length(name) between 1 and 80),
  item jsonb not null check (jsonb_typeof(item) = 'object'),
  added_at timestamptz not null default now(),
  primary key (kind, name)
);
alter table public.clics_library enable row level security;   -- אין הרשאות ישירות: רק דרך הפונקציות
revoke all on public.clics_library from public, anon, authenticated;

-- האם פריט תקין, באותן בדיקות של האתר ושל האפליקציה
create or replace function public.clics_library_ok(p_kind text, p_item jsonb) returns boolean
language plpgsql immutable set search_path = '' as $$
declare n jsonb; total numeric := 0;
begin
  if p_kind = 'drawing' then
    return coalesce(p_item ->> 'type' = 'robokeff-led-drawing' and p_item -> 'schema' = '1' and p_item -> 'width' = '7' and p_item -> 'height' = '5'
      and jsonb_typeof(p_item -> 'pixels') = 'array' and jsonb_array_length(p_item -> 'pixels') = 35
      and not exists (select 1 from jsonb_array_elements(p_item -> 'pixels') x where jsonb_typeof(x) <> 'boolean'), false);
  end if;
  if p_kind is distinct from 'melody' or p_item ->> 'type' is distinct from 'robokeff-melody' or p_item -> 'schema' is distinct from '1'
    or jsonb_typeof(p_item -> 'bpm') is distinct from 'number' or jsonb_typeof(p_item -> 'notes') is distinct from 'array' then return false; end if;
  if (p_item ->> 'bpm')::numeric not between 40 and 240 or jsonb_array_length(p_item -> 'notes') not between 1 and 128 then return false; end if;
  for n in select * from jsonb_array_elements(p_item -> 'notes') loop
    if jsonb_typeof(n -> 'frequency') is distinct from 'number' or jsonb_typeof(n -> 'beats') is distinct from 'number' then return false; end if;
    if ((n ->> 'frequency')::numeric <> 0 and (n ->> 'frequency')::numeric not between 100 and 4000)
      or (n ->> 'beats')::numeric not between 0.25 and 4 or length(coalesce(n ->> 'label', '')) > 40 then return false; end if;
    total := total + (n ->> 'beats')::numeric;
  end loop;
  return total * 60 / (p_item ->> 'bpm')::numeric <= 300;
end $$;

-- כל המאגר: {"melodies": [...], "drawings": [...]}, מהישן לחדש
create or replace function public.clics_library_get() returns jsonb
language sql stable security definer set search_path = '' as $$
  select jsonb_build_object(
    'melodies', coalesce(jsonb_agg(item order by added_at, name) filter (where kind = 'melody'), '[]'::jsonb),
    'drawings', coalesce(jsonb_agg(item order by added_at, name) filter (where kind = 'drawing'), '[]'::jsonb))
  from public.clics_library;
$$;

-- שמירה לכולם: [{"kind": "melody", "name": "שיר", "item": {...}}]. item = null מוחק. עד 300 מכל סוג.
create or replace function public.clics_library_set(p_admin text, p_items jsonb) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare s text; e jsonb;
begin
  if p_items is null or jsonb_typeof(p_items) <> 'array' or jsonb_array_length(p_items) not between 1 and 100 then
    return jsonb_build_object('state', 'bad_items'); end if;
  for e in select * from jsonb_array_elements(p_items) loop
    if coalesce(e ->> 'kind' not in ('melody', 'drawing'), true) or coalesce(length(trim(e ->> 'name')) not between 1 and 80, true)
      or (coalesce(jsonb_typeof(e -> 'item'), 'null') <> 'null' and not public.clics_library_ok(e ->> 'kind', e -> 'item'))
    then return jsonb_build_object('state', 'bad_items'); end if;
  end loop;
  s := public.clics_admin_check(p_admin);
  if s <> 'ok' then return jsonb_build_object('state', s); end if;
  if (select count(*) from public.clics_library) + jsonb_array_length(p_items) > 300 and exists (
    select 1 from (values ('melody'), ('drawing')) k(kind)
    where (select count(*) from public.clics_library l where l.kind = k.kind)
      + (select count(distinct trim(x ->> 'name')) from jsonb_array_elements(p_items) x
         where x ->> 'kind' = k.kind and coalesce(jsonb_typeof(x -> 'item'), 'null') <> 'null'
           and not exists (select 1 from public.clics_library l where l.kind = k.kind and l.name = trim(x ->> 'name'))) > 300)
  then return jsonb_build_object('state', 'full'); end if;
  for e in select * from jsonb_array_elements(p_items) loop
    if coalesce(jsonb_typeof(e -> 'item'), 'null') = 'null' then
      delete from public.clics_library where kind = e ->> 'kind' and name = trim(e ->> 'name');
    else
      insert into public.clics_library (kind, name, item)
        values (e ->> 'kind', trim(e ->> 'name'), (e -> 'item') || jsonb_build_object('name', trim(e ->> 'name')))
        on conflict (kind, name) do update set item = excluded.item;
    end if;
  end loop;
  return jsonb_build_object('state', 'ok', 'library', public.clics_library_get());
end $$;

revoke all on function public.clics_library_ok(text, jsonb), public.clics_library_get(), public.clics_library_set(text, jsonb) from public, anon, authenticated;
grant execute on function public.clics_library_get(), public.clics_library_set(text, jsonb) to anon, authenticated;

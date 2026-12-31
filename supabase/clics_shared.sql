-- הגלריה של כולם בקליקסכיף: כל דגם ששומרים באתר מופיע אצל כולם מיד, בלי אישור (ברוך, 31.12).
-- מריצים אחרי clics_entry.sql: שם נמצאות בדיקות קוד התלמידים וסיסמת הניהול.
-- שמירה דורשת את קוד התלמידים או את סיסמת הניהול. קריאה פתוחה, כמו שאר הדגמים של האתר.
-- לכל מכשיר מפתח סודי משלו, ומזהה הדגם מחושב ממנו: אף אחד לא יכול לשנות או למחוק דגם של מכשיר אחר, רק המנהל.
-- דגם שהמנהל מחק נשאר כשורה ריקה, כדי ששמירה חוזרת מאותו מכשיר לא תחזיר אותו.
-- מחיקה של הרבה דגמים יחד, למשל כל מה שנשמר בשעה האחרונה:
--   delete from public.clics_shared where saved_at > now() - interval '1 hour';
-- אפשר להריץ שוב: מה שכבר נשמר נשאר.

create sequence if not exists public.clics_shared_seq;
create table if not exists public.clics_shared (
  id text primary key,
  owner text not null,
  name text not null check (length(name) between 1 and 40),
  model jsonb,                                     -- { board, model3d }, או null לדגם שהמנהל מחק
  n bigint not null default nextval('public.clics_shared_seq'),    -- סדר ההוספה
  at bigint not null default nextval('public.clics_shared_seq'),   -- משתנה בכל שמירה
  saved_at timestamptz not null default now()
);
create unique index if not exists clics_shared_n on public.clics_shared (n);
create index if not exists clics_shared_owner on public.clics_shared (owner);
create index if not exists clics_shared_saved on public.clics_shared (saved_at);
alter table public.clics_shared enable row level security;   -- אין הרשאות ישירות: רק דרך הפונקציות
revoke all on public.clics_shared from public, anon, authenticated;
revoke all on sequence public.clics_shared_seq from public, anon, authenticated;

-- דף של עד 60 דגמים, מהחדש לישן. p_before: ה-n של הדגם האחרון בדף הקודם
create or replace function public.clics_shared_get(p_before bigint default null) returns jsonb
language sql stable security definer set search_path = '' as $$
  select coalesce(jsonb_agg(jsonb_build_object('id', id, 'n', n, 'at', at, 'name', name,
    'board', model -> 'board', 'model3d', model -> 'model3d') order by n desc), '[]'::jsonb)
  from (select * from public.clics_shared where model is not null and (p_before is null or n < p_before)
    order by n desc limit 60) p;
$$;

create or replace function public.clics_shared_id(p_key text, p_local text) returns text
language sql immutable set search_path = '' as $$
  select left(encode(extensions.digest(p_key || ':' || p_local, 'sha256'), 'hex'), 24);
$$;

-- שמירת דגם אחד. p_admin (סיסמת ניהול) או p_code (קוד תלמידים). p_id: דגם קיים של מישהו אחר, למנהל בלבד.
-- מחזירה state: ok (עם id ו-at), removed (המנהל מחק אותו), bad_model, busy, full, או תשובת בדיקת הקוד או הסיסמה.
create or replace function public.clics_shared_set(p_key text, p_local text, p_name text, p_model jsonb,
  p_code text default null, p_admin text default null, p_id text default null) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare s text; v_name text; v_id text; v_owner text; r public.clics_shared; v_model jsonb;
begin
  v_name := trim(left(trim(regexp_replace(coalesce(p_name, ''), '[[:cntrl:]\u200B-\u200F\u202A-\u202E\u2060-\u2069]', '', 'g')), 40));
  if v_name = '' or coalesce(p_key !~ '^[0-9a-f]{32,64}$', true) or coalesce(p_local !~ '^[A-Za-z0-9_-]{1,60}$', true)
    or coalesce(jsonb_typeof(p_model -> 'board') not in ('object', 'array'), true)
    or coalesce(jsonb_typeof(p_model -> 'model3d'), 'null') not in ('object', 'null')
  then return jsonb_build_object('state', 'bad_model'); end if;
  v_model := jsonb_build_object('board', p_model -> 'board', 'model3d', p_model -> 'model3d');
  if length(v_model::text) > 300000 then return jsonb_build_object('state', 'bad_model'); end if;

  if p_admin is not null then s := public.clics_admin_check(p_admin);
  else s := public.clics_entry_check(p_code) ->> 'state'; end if;
  if s <> 'ok' then return jsonb_build_object('state', s); end if;   -- מכאן שמירות עוברות אחת אחת: הבדיקה נועלת את השורה שלה

  if p_id is not null then
    if p_admin is null then return jsonb_build_object('state', 'wrong'); end if;
    update public.clics_shared set name = v_name, model = v_model, at = nextval('public.clics_shared_seq')
      where id = p_id and model is not null returning * into r;
    if r.id is null then return jsonb_build_object('state', 'removed'); end if;
    return jsonb_build_object('state', 'ok', 'id', r.id, 'at', r.at);
  end if;

  v_id := public.clics_shared_id(p_key, p_local);
  v_owner := public.clics_shared_id(p_key, 'owner');
  select * into r from public.clics_shared where id = v_id;
  if p_admin is null then
    if r.id is not null and r.model is null then return jsonb_build_object('state', 'removed'); end if;
    -- כיתה שלמה שומרת יחד, אבל לא תוכנה ששולחת בלי סוף
    if (select count(*) from public.clics_shared where saved_at > now() - interval '1 minute') >= 90 then
      return jsonb_build_object('state', 'busy'); end if;
    if r.id is null and (select count(*) from public.clics_shared where owner = v_owner) >= 200 then
      return jsonb_build_object('state', 'full'); end if;
  end if;
  if r.id is null and (select count(*) from public.clics_shared where model is not null) >= 3000 then
    return jsonb_build_object('state', 'full'); end if;
  insert into public.clics_shared (id, owner, name, model) values (v_id, v_owner, v_name, v_model)
    on conflict (id) do update set name = excluded.name, model = excluded.model,
      at = nextval('public.clics_shared_seq'), saved_at = now()
    returning * into r;
  return jsonb_build_object('state', 'ok', 'id', r.id, 'at', r.at);
end $$;

-- מחיקה: המנהל לפי p_id, או המכשיר ששמר לפי המפתח שלו
create or replace function public.clics_shared_remove(p_id text default null, p_admin text default null,
  p_key text default null, p_local text default null) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare s text;
begin
  if p_admin is not null then
    s := public.clics_admin_check(p_admin);
    if s <> 'ok' then return jsonb_build_object('state', s); end if;
    update public.clics_shared set model = null, name = '-' where id = p_id;
  elsif p_key ~ '^[0-9a-f]{32,64}$' and p_local is not null then
    delete from public.clics_shared where id = public.clics_shared_id(p_key, p_local) and model is not null;
  else return jsonb_build_object('state', 'wrong'); end if;
  return jsonb_build_object('state', 'ok');
end $$;

revoke all on function public.clics_shared_id(text, text), public.clics_shared_get(bigint),
  public.clics_shared_set(text, text, text, jsonb, text, text, text), public.clics_shared_remove(text, text, text, text) from public, anon, authenticated;
grant execute on function public.clics_shared_get(bigint),
  public.clics_shared_set(text, text, text, jsonb, text, text, text), public.clics_shared_remove(text, text, text, text) to anon, authenticated;

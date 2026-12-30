-- קוד הכניסה לתלמידים של עורך קליקס.
-- שורה אחת: hash של הקוד, מספר שעולה בכל שינוי, ו-hash של סיסמת הניהול.
-- לא כותבים כאן שום קוד או סיסמה. הסיסמה נקבעת בפעם הראשונה ששומרים קוד מתוך האתר.
-- איפוס סיסמה שנשכחה: update public.clics_entry set admin_hash = null;

create table if not exists public.clics_entry (
  id boolean primary key default true check (id),
  code_hash text,
  ver integer not null default 0,
  admin_hash text,
  tries integer not null default 0,
  tries_from timestamptz not null default now(),
  admin_fails integer not null default 0,
  admin_locked_until timestamptz
);
insert into public.clics_entry (id) values (true) on conflict do nothing;
alter table public.clics_entry enable row level security;   -- אין הרשאות ישירות: רק דרך הפונקציות
revoke all on public.clics_entry from public, anon, authenticated;

-- האם יש קוד, ואיזה מספר שינוי (מכשיר שנכנס זוכר את המספר)
create or replace function public.clics_entry_state() returns jsonb
language sql stable security definer set search_path = '' as $$
  select jsonb_build_object('on', code_hash is not null, 'ver', ver, 'hasAdmin', admin_hash is not null)
  from public.clics_entry;
$$;

-- בדיקת קוד של תלמיד. עד 60 טעויות בדקה לכל האתר, נגד ניחוש אוטומטי.
create or replace function public.clics_entry_check(p_code text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare r public.clics_entry;
begin
  select * into r from public.clics_entry for update;
  if r.code_hash is null then return jsonb_build_object('state', 'ok', 'ver', r.ver); end if;
  if r.tries_from < now() - interval '1 minute' then
    update public.clics_entry set tries = 0, tries_from = now();
    r.tries := 0;
  end if;
  if r.tries >= 60 then return jsonb_build_object('state', 'busy'); end if;
  if p_code ~ '^[0-9]{4}$' and extensions.crypt(p_code, r.code_hash) = r.code_hash then
    return jsonb_build_object('state', 'ok', 'ver', r.ver);
  end if;
  update public.clics_entry set tries = tries + 1;
  return jsonb_build_object('state', 'wrong');
end $$;

-- קביעת קוד (4 ספרות), או ביטול שלו (null). 8 סיסמאות שגויות נועלות ל-15 דקות.
create or replace function public.clics_entry_set(p_admin text, p_code text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare r public.clics_entry;
begin
  select * into r from public.clics_entry for update;
  if p_code is not null and p_code !~ '^[0-9]{4}$' then return jsonb_build_object('state', 'bad_code'); end if;
  if r.admin_locked_until > now() then return jsonb_build_object('state', 'locked'); end if;
  if p_admin is null or length(p_admin) < 8 or octet_length(p_admin) > 72 then
    return jsonb_build_object('state', case when r.admin_hash is null then 'bad_admin' else 'wrong' end);
  end if;
  if r.admin_hash is null then
    update public.clics_entry set admin_hash = extensions.crypt(p_admin, extensions.gen_salt('bf', 8));
  elsif extensions.crypt(p_admin, r.admin_hash) <> r.admin_hash then
    update public.clics_entry set
      admin_fails = case when admin_fails >= 7 then 0 else admin_fails + 1 end,
      admin_locked_until = case when admin_fails >= 7 then now() + interval '15 minutes' end;
    return jsonb_build_object('state', 'wrong');
  end if;
  update public.clics_entry set admin_fails = 0, admin_locked_until = null, tries = 0, ver = ver + 1,
    code_hash = case when p_code is null then null else extensions.crypt(p_code, extensions.gen_salt('bf', 6)) end
  returning * into r;
  return jsonb_build_object('state', 'ok', 'on', r.code_hash is not null, 'ver', r.ver);
end $$;

revoke all on function public.clics_entry_state(), public.clics_entry_check(text), public.clics_entry_set(text, text) from public;
grant execute on function public.clics_entry_state(), public.clics_entry_check(text), public.clics_entry_set(text, text) to anon, authenticated;

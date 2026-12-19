-- MONO96 カレンダー：通知のための準備（SupabaseのSQLエディタで1回だけ実行）

-- ① 通知の受け取り先（スマホごとに1行。本人だけが見る・書く・消す）
create table if not exists public.push_subs (
  id bigint generated always as identity primary key,
  user_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  endpoint text not null unique,
  p256dh text not null,
  auth text not null,
  created_at timestamptz not null default now()
);
alter table public.push_subs enable row level security;
drop policy if exists "push_subs_own" on public.push_subs;
create policy "push_subs_own" on public.push_subs
  for all to authenticated
  using (user_id = auth.uid())
  with check (user_id = auth.uid());

-- ② 通知の係だけが使う設定（鍵と合言葉）。鍵をかけて、アプリからは見えないようにする
create table if not exists public.push_config (
  id int primary key default 1 check (id = 1),
  vapid_public text,
  vapid_private jsonb,
  cron_secret text not null default gen_random_uuid()::text
);
alter table public.push_config enable row level security;
insert into public.push_config (id) values (1) on conflict (id) do nothing;

-- ③ 送った通知の記録（同じ通知を2回送らないため）。これもアプリからは見えない
create table if not exists public.push_log (
  key text primary key,
  sent_at timestamptz not null default now()
);
alter table public.push_log enable row level security;

-- ④ 時計係：30分ごと（毎時0分・30分）に通知の係（mono96-push）を呼ぶ
create extension if not exists pg_cron;
create extension if not exists pg_net;
select cron.unschedule('mono96-push') where exists (select 1 from cron.job where jobname = 'mono96-push');
select cron.schedule('mono96-push', '0,30 * * * *', $$
  select net.http_post(
    url := 'https://dklbteqstmogvqtufgme.supabase.co/functions/v1/mono96-push',
    headers := jsonb_build_object(
      'Content-Type', 'application/json',
      'x-cron-secret', (select cron_secret from public.push_config where id = 1)
    ),
    body := '{"mode":"cron"}'::jsonb
  );
$$);

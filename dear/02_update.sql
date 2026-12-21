-- Run once. Deletes and recreates the letter tables (keeps your admin in profiles).
drop table if exists public.messages, public.letters, public.invitations, public.recipients, public.activity_log, public.rate_limits cascade;
create table public.recipients(id uuid primary key default gen_random_uuid(), initials text not null, username text unique, avatar text, created_at timestamptz default now());
create table public.invitations(id uuid primary key default gen_random_uuid(), recipient_id uuid not null references public.recipients on delete cascade, code_hash text unique not null, status text not null default 'active', created_at timestamptz default now());
create table public.letters(id uuid primary key default gen_random_uuid(), recipient_id uuid not null references public.recipients on delete cascade, title text not null, body text not null, signature text, published boolean not null default false, created_at timestamptz default now());
create table public.messages(id uuid primary key default gen_random_uuid(), recipient_id uuid not null references public.recipients on delete cascade, letter_id uuid references public.letters on delete set null, from_admin boolean not null, body text not null, read boolean not null default false, created_at timestamptz default now());
create table public.rate_limits(key text primary key, hits int not null, started timestamptz not null);
-- RLS on with no policies: only the server (service_role key) can read or write.
alter table public.recipients enable row level security;
alter table public.invitations enable row level security;
alter table public.letters enable row level security;
alter table public.messages enable row level security;
alter table public.rate_limits enable row level security;
alter table public.profiles enable row level security;
do $$ declare p record; begin
  for p in select policyname from pg_policies where schemaname='public' and tablename='profiles' loop
    execute format('drop policy %I on public.profiles', p.policyname);
  end loop;
end $$;
create or replace function public.hit(k text, max_hits int, secs int) returns boolean language plpgsql as $$
declare n int;
begin
  insert into public.rate_limits as r values (k, 1, now())
  on conflict (key) do update set
    hits = case when r.started < now() - make_interval(secs => secs) then 1 else r.hits + 1 end,
    started = case when r.started < now() - make_interval(secs => secs) then now() else r.started end
  returning hits into n;
  return n <= max_hits;
end $$;
revoke execute on function public.hit from public, anon, authenticated;
grant execute on function public.hit to service_role;

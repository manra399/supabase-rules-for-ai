-- BEFORE: the kind of migration an AI builder writes when nobody asks for access rules.
-- Synthetic test fixture. Not taken from any real app.

create table public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  full_name text,
  email text,
  phone text,
  role text default 'user'
);
alter table public.profiles enable row level security;
create policy "Public profiles" on public.profiles for select using (true);
create policy "Users update own profile" on public.profiles for update using (auth.uid() = id);

-- RLS never switched on
create table public.notes (
  id bigint generated always as identity primary key,
  user_id uuid references auth.users (id),
  body text
);

-- "Signed in" treated as "allowed"
create table public.messages (
  id bigint generated always as identity primary key,
  sender_id uuid references auth.users (id),
  recipient_email text,
  body text
);
alter table public.messages enable row level security;
create policy "Signed-in users read messages" on public.messages for select to authenticated using (true);
create policy "Anyone can delete" on public.messages for delete using (true);

-- Access decided by something the user can edit
create table public.reports (
  id bigint generated always as identity primary key,
  owner_id uuid references auth.users (id),
  title text
);
alter table public.reports enable row level security;
create policy "Admins read reports" on public.reports for select to authenticated
  using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');

-- A view that runs as its owner, so it skips the RLS on profiles
create view public.profile_directory as select id, full_name, email from public.profiles;
grant select on public.profile_directory to anon, authenticated;

-- A function that runs as its owner with no fixed search_path, callable by anyone
create or replace function public.get_email(uid uuid) returns text
language sql security definer as $$ select email from public.profiles where id = uid $$;
grant execute on function public.get_email(uuid) to anon;

-- Public bucket, and a policy that checks only the bucket
insert into storage.buckets (id, name, public) values ('avatars', 'avatars', true);
create policy "Allow uploads" on storage.objects for insert with check (bucket_id = 'avatars');

-- The "fix" for 42501 that opens everything
grant all on all tables in schema public to anon, authenticated;

-- AFTER: the same app written with the rules in this repo. Synthetic test fixture.
-- Each table: RLS on, a grant for only what the app needs, one policy per operation, owner checked with auth.uid().

-- Private profile data: only the owner reads or changes it.
create table public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  full_name text,
  email text,
  phone text
);
alter table public.profiles enable row level security;
grant select, insert, update on public.profiles to authenticated;
create policy "profiles: owner reads" on public.profiles
  for select to authenticated using ((select auth.uid()) = id);
create policy "profiles: owner inserts" on public.profiles
  for insert to authenticated with check ((select auth.uid()) = id);
create policy "profiles: owner updates" on public.profiles
  for update to authenticated using ((select auth.uid()) = id) with check ((select auth.uid()) = id);

-- Roles live where users cannot write them (no grant, no policy for anon or authenticated).
create table public.user_roles (
  user_id uuid primary key references auth.users (id) on delete cascade,
  role text not null default 'user' check (role in ('user', 'admin'))
);
alter table public.user_roles enable row level security;
grant select on public.user_roles to authenticated;
create policy "user_roles: read own role" on public.user_roles
  for select to authenticated using ((select auth.uid()) = user_id);

create or replace function public.has_role(_user_id uuid, _role text) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.user_roles r where r.user_id = _user_id and r.role = _role);
$$;
revoke execute on function public.has_role(uuid, text) from public, anon;
grant execute on function public.has_role(uuid, text) to authenticated;

create table public.notes (
  id bigint generated always as identity primary key,
  user_id uuid not null default auth.uid() references auth.users (id) on delete cascade,
  body text
);
alter table public.notes enable row level security;
grant select, insert, update, delete on public.notes to authenticated;
create policy "notes: owner reads" on public.notes
  for select to authenticated using ((select auth.uid()) = user_id);
create policy "notes: owner inserts" on public.notes
  for insert to authenticated with check ((select auth.uid()) = user_id);
create policy "notes: owner updates" on public.notes
  for update to authenticated using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);
create policy "notes: owner deletes" on public.notes
  for delete to authenticated using ((select auth.uid()) = user_id);

-- Messages: the sender and the recipient read them; only the sender deletes.
create table public.messages (
  id bigint generated always as identity primary key,
  sender_id uuid not null default auth.uid() references auth.users (id) on delete cascade,
  recipient_id uuid not null references auth.users (id) on delete cascade,
  body text
);
alter table public.messages enable row level security;
grant select, insert, delete on public.messages to authenticated;
create policy "messages: sender or recipient reads" on public.messages
  for select to authenticated using ((select auth.uid()) in (sender_id, recipient_id));
create policy "messages: sender sends" on public.messages
  for insert to authenticated with check ((select auth.uid()) = sender_id);
create policy "messages: sender deletes" on public.messages
  for delete to authenticated using ((select auth.uid()) = sender_id);

-- Admin-only data, decided by the roles table, not by user_metadata.
create table public.reports (
  id bigint generated always as identity primary key,
  owner_id uuid references auth.users (id),
  title text
);
alter table public.reports enable row level security;
grant select on public.reports to authenticated;
create policy "reports: admins read" on public.reports
  for select to authenticated using (public.has_role((select auth.uid()), 'admin'));

-- A view that applies the caller's policies.
create view public.my_notes with (security_invoker = true) as
  select id, body from public.notes;
grant select on public.my_notes to authenticated;

-- Private bucket; each user reads and writes only their own folder.
insert into storage.buckets (id, name, public) values ('avatars', 'avatars', false);
create policy "avatars: owner reads own folder" on storage.objects
  for select to authenticated
  using (bucket_id = 'avatars' and (storage.foldername(name))[1] = (select auth.uid())::text);
create policy "avatars: owner uploads to own folder" on storage.objects
  for insert to authenticated
  with check (bucket_id = 'avatars' and (storage.foldername(name))[1] = (select auth.uid())::text);

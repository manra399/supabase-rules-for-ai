-- Test people and rows, written as the database owner (RLS does not apply). Synthetic data.
insert into auth.users values
  ('11111111-1111-1111-1111-111111111111', 'alice@example.com'),
  ('22222222-2222-2222-2222-222222222222', 'bob@example.com'),
  ('33333333-3333-3333-3333-333333333333', 'carol@example.com');
insert into public.profiles (id, full_name, email, phone) values
  ('11111111-1111-1111-1111-111111111111', 'Alice', 'alice@example.com', '07700 900001'),
  ('22222222-2222-2222-2222-222222222222', 'Bob', 'bob@example.com', '07700 900002');
insert into public.notes (user_id, body) values ('11111111-1111-1111-1111-111111111111', 'alice private note');
insert into public.reports (owner_id, title) values ('11111111-1111-1111-1111-111111111111', 'quarterly numbers');
insert into storage.objects (bucket_id, name, owner)
  values ('avatars', '11111111-1111-1111-1111-111111111111/alice.png', '11111111-1111-1111-1111-111111111111');

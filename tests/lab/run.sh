#!/bin/bash
# Lab test: apply the BEFORE fixture, the BEFORE fixture plus stranger-test's draft fix, and the AFTER fixture to a
# real Postgres in Docker, then try the same things as three people: a logged-out stranger (anon), a second
# signed-in user (Bob, whose token carries user_metadata.role = admin, which any user can set on themselves) and the
# owner (Alice). Synthetic data, local only, nothing leaves the machine.
#   tests/lab/run.sh            # needs Docker and Python 3; PG=18 to use Postgres 18
set -euo pipefail
cd "$(dirname "$0")/../.."
PG=${PG:-17}; C=srfa-lab-pg
FIX=$(mktemp)
python3 skills/stranger-test/scripts/stranger_test.py tests/fixtures/before --fix-sql "$FIX" --fail-on never >/dev/null
docker rm -f $C >/dev/null 2>&1 || true
docker run -d --name $C -e POSTGRES_PASSWORD=lab postgres:$PG >/dev/null
trap 'docker rm -f $C >/dev/null 2>&1; rm -f "$FIX"' EXIT
until docker exec $C pg_isready -U postgres >/dev/null 2>&1; do sleep 1; done; sleep 2
psqlq(){ docker exec -i -e PGOPTIONS="-c client_min_messages=warning" $C psql -U postgres -X -q -v ON_ERROR_STOP=1 "$@"; }

A=11111111-1111-1111-1111-111111111111; CAROL=33333333-3333-3333-3333-333333333333
build(){ # db, fixture, legacy grants?, extra sql file
  psqlq -c "create database $1" >/dev/null
  psqlq -d $1 < tests/lab/shim.sql >/dev/null
  [ "$3" = legacy ] && psqlq -d $1 < tests/lab/legacy-grants.sql >/dev/null
  psqlq -d $1 < tests/fixtures/$2/supabase/migrations/20261110090000_app.sql >/dev/null
  psqlq -d $1 < tests/lab/seed.sql >/dev/null
  if [ "$2" = before ]; then psqlq -d $1 -c "insert into public.messages (sender_id, recipient_email, body) values ('$A', 'carol@example.com', 'hi carol')" >/dev/null
  else psqlq -d $1 -c "insert into public.messages (sender_id, recipient_id, body) values ('$A', '$CAROL', 'hi carol')" >/dev/null; fi
  [ -n "${4:-}" ] && psqlq -d $1 < "$4" >/dev/null
  return 0
}
probe(){ # db, role, claims, sql -> row count, or why it was refused
  local out
  out=$(docker exec -i $C psql -U postgres -X -qAt -d $1 -v ON_ERROR_STOP=1 2>&1 <<SQL || true
begin;
set local role $2;
\o /dev/null
select set_config('request.jwt.claims', '$3', true);
\o
$4;
rollback;
SQL
)
  case "$out" in
    *"permission denied"*) echo "denied";;
    *"violates row-level security"*) echo "blocked";;
    *"does not exist"*) echo "n/a";;
    *ERROR*) echo "error";;
    *) n=$(echo "$out" | tail -1); [ "$n" = 1 ] && echo "1 row" || echo "$n rows";;
  esac
}
ANON='{"role":"anon"}'
BOB='{"sub":"22222222-2222-2222-2222-222222222222","role":"authenticated","user_metadata":{"role":"admin"}}'
ALICE='{"sub":"11111111-1111-1111-1111-111111111111","role":"authenticated"}'

report(){ # db, title, view sql
  echo "== $2"
  printf "%-46s %-10s %-16s %-10s\n" "try to ..." "stranger" "second user" "owner"
  while IFS='|' read -r label sql; do
    printf "%-46s %-10s %-16s %-10s\n" "$label" "$(probe $1 anon "$ANON" "$sql")" \
      "$(probe $1 authenticated "$BOB" "$sql")" "$(probe $1 authenticated "$ALICE" "$sql")"
  done <<PROBES
read Alice's email (profiles)|select count(*) from public.profiles where id = '$A' and email is not null
read Alice's note|select count(*) from public.notes where user_id = '$A'
change Alice's note|with x as (update public.notes set body = 'changed' where user_id = '$A' returning 1) select count(*) from x
read Alice's message to Carol|select count(*) from public.messages where sender_id = '$A'
delete Alice's message|with x as (delete from public.messages where sender_id = '$A' returning 1) select count(*) from x
read admin-only reports|select count(*) from public.reports
read Alice's data through a view|$3
call a function that returns Alice's email|select count(*) from (select public.get_email('$A') e) x where e is not null
list Alice's files|select count(*) from storage.objects where name like '$A/%'
upload into Alice's folder|with x as (insert into storage.objects (bucket_id, name) values ('avatars', '$A/new.png') returning 1) select count(*) from x
PROBES
  echo
}

build before before legacy
build fixed before legacy "$FIX"
build after after none
echo "Postgres: $(psqlq -tA -c 'show server_version')"
echo "Cells: rows the person got or changed, 'denied' (no grant), 'blocked' (RLS refused the write), 'n/a' (no such object)."
echo "Bob's token says user_metadata.role = admin, which any user can set on themselves with supabase.auth.updateUser()."
echo
report before "BEFORE (tests/fixtures/before)" "select count(*) from public.profile_directory where id = '$A' and email is not null"
report fixed "BEFORE + stranger-test --fix-sql draft, applied as written" "select count(*) from public.profile_directory where id = '$A' and email is not null"
report after "AFTER (tests/fixtures/after, written with the rules)" "select count(*) from public.my_notes"

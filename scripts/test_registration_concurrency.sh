#!/usr/bin/env bash
# End-to-end concurrency regression for trusted release registration.
# Requires a disposable local Supabase/PostgreSQL database with all branch migrations applied.
# Never point this script at production.
set -euo pipefail

required=(FT_TEST_DATABASE_URL FT_TEST_ORG_ID FT_TEST_PROJECT_ID FT_TEST_ACTOR_ID FT_TEST_KEY_ID FT_TEST_KEY_FINGERPRINT FT_TEST_ARTIFACT_SHA256 FT_TEST_MANIFEST_SHA256 FT_TEST_SIGNATURE_SHA256)
for name in "${required[@]}"; do
  if [[ -z "${!name:-}" ]]; then
    printf 'Missing required environment variable: %s\n' "$name" >&2
    exit 2
  fi
done

for bin in psql date; do
  command -v "$bin" >/dev/null 2>&1 || { echo "Missing required command: $bin" >&2; exit 2; }
done

# Keep identifiers and hashes in psql variables; validate UUIDs and fixed-length digests
# before interpolating anything into the test.
uuid_re='^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89aAbB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$'
hash_re='^[0-9a-fA-F]{64}$'
fp_re='^[0-9a-fA-F]{16}$'
for name in FT_TEST_ORG_ID FT_TEST_PROJECT_ID FT_TEST_ACTOR_ID FT_TEST_KEY_ID; do
  [[ "${!name}" =~ $uuid_re ]] || { echo "$name must be a UUID" >&2; exit 2; }
done
[[ "$FT_TEST_ARTIFACT_SHA256" =~ $hash_re ]] || { echo "FT_TEST_ARTIFACT_SHA256 must be 64 hex characters" >&2; exit 2; }
[[ "$FT_TEST_MANIFEST_SHA256" =~ $hash_re ]] || { echo "FT_TEST_MANIFEST_SHA256 must be 64 hex characters" >&2; exit 2; }
[[ "$FT_TEST_SIGNATURE_SHA256" =~ $hash_re ]] || { echo "FT_TEST_SIGNATURE_SHA256 must be 64 hex characters" >&2; exit 2; }
[[ "$FT_TEST_KEY_FINGERPRINT" =~ $fp_re ]] || { echo "FT_TEST_KEY_FINGERPRINT must be 16 hex characters" >&2; exit 2; }

# Refuse remote database URLs: this destructive test is for localhost only.
if [[ ! "$FT_TEST_DATABASE_URL" =~ @(localhost|127\.0\.0\.1|\[::1\])(:[0-9]+)?/ ]]; then
  echo "Refusing non-local database URL. Use a disposable localhost PostgreSQL/Supabase database." >&2
  exit 2
fi

# Verify the actor can both register releases and revoke keys, and that the key
# is active and scoped to this exact project before any test writes occur.
fixture_check="$(psql "$FT_TEST_DATABASE_URL" -X -At -v ON_ERROR_STOP=1 \
  -v org="$FT_TEST_ORG_ID" -v project="$FT_TEST_PROJECT_ID" \
  -v actor="$FT_TEST_ACTOR_ID" -v key="$FT_TEST_KEY_ID" \
  -v key_fp="$FT_TEST_KEY_FINGERPRINT" <<'SQL'
select
  (select count(*) from public.organization_memberships
   where organization_id=:'org'::uuid and user_id=:'actor'::uuid
     and role in ('owner','admin'))::text || ':' ||
  (select count(*) from public.signing_keys
   where id=:'key'::uuid and organization_id=:'org'::uuid
     and project_id=:'project'::uuid and key_fingerprint=lower(:'key_fp')
     and algorithm='Ed25519' and status='active')::text;
SQL
)"
if [[ "$fixture_check" != "1:1" ]]; then
  echo "Fixture check failed: require one owner/admin membership and one active project-scoped Ed25519 key (got $fixture_check)." >&2
  exit 2
fi

run_registration() {
  local version="$1"
  local artifact="$2"
  local output_file="$3"
  psql "$FT_TEST_DATABASE_URL" -X -v ON_ERROR_STOP=1 \
    -v org="$FT_TEST_ORG_ID" -v project="$FT_TEST_PROJECT_ID" \
    -v actor="$FT_TEST_ACTOR_ID" -v key_fp="$FT_TEST_KEY_FINGERPRINT" \
    -v artifact_sha="$FT_TEST_ARTIFACT_SHA256" \
    -v manifest_sha="$FT_TEST_MANIFEST_SHA256" \
    -v signature_sha="$FT_TEST_SIGNATURE_SHA256" \
    -v version="$version" -v artifact="$artifact" >"$output_file" 2>&1 <<'SQL'
begin;
set local role service_role;
select set_config('request.jwt.claim.role','service_role',true);
select public.register_verified_release(
  :'org'::uuid,
  :'project'::uuid,
  :'version',
  :'artifact',
  lower(:'artifact_sha'),
  jsonb_build_object(
    'trust_registry', jsonb_build_object(
      'provider','firmwaretrust',
      'organization_id', :'org',
      'project_id', :'project'
    ),
    'signature', jsonb_build_object(
      'algorithm','Ed25519',
      'key_id', lower(:'key_fp'),
      'value','Y29uY3VycmVuY3ktdGVzdA=='
    ),
    'artifact', jsonb_build_object(
      'filename', :'artifact',
      'digest_algorithm','sha256',
      'digest', lower(:'artifact_sha'),
      'size_bytes', 1
    )
  ),
  :'actor'::uuid,
  lower(:'key_fp'),
  lower(:'manifest_sha'),
  lower(:'signature_sha')
);
commit;
SQL
}

wait_for_marker() {
  local label="$1"
  local output_file="$2"
  local pid="$3"
  local marker_file="$4"

  # The psql \! command creates a file only after the preceding lock statement
  # has returned. Unlike redirected stdout, this signal is not subject to stdio buffering.
  for _ in {1..75}; do
    if [[ -e "$marker_file" ]]; then
      return 0
    fi
    if ! kill -0 "$pid" 2>/dev/null; then
      cat "$output_file" >&2
      echo "FAIL: $label lock-holder exited before confirming lock acquisition" >&2
      return 1
    fi
    sleep 0.2
  done

  cat "$output_file" >&2
  echo "FAIL: timed out waiting for $label lock-holder readiness marker" >&2
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  rm -f "$marker_file"
  return 1
}

wait_for_lock_and_check() {
  local label="$1"
  local version="$2"
  local artifact="$3"
  local output_file
  output_file="$(mktemp)"
  local started=$SECONDS
  run_registration "$version" "$artifact" "$output_file" &
  local pid=$!
  wait "$pid"
  local elapsed=$((SECONDS-started))
  if (( elapsed < 4 )); then
    cat "$output_file" >&2
    rm -f "$output_file"
    echo "FAIL: $label registration did not visibly wait for the 5-second lock (elapsed ${elapsed}s)" >&2
    return 1
  fi
  if ! grep -q '"attestation_created": true' "$output_file"; then
    cat "$output_file" >&2
    rm -f "$output_file"
    echo "FAIL: $label registration did not return a successful attestation" >&2
    return 1
  fi
  rm -f "$output_file"
  echo "PASS: $label registration waited for the lock and committed (elapsed ${elapsed}s)"
}

echo "Safety check: this test writes releases and may revoke the supplied disposable key."
echo "Database host: $(psql "$FT_TEST_DATABASE_URL" -X -Atqc 'select inet_server_addr()' 2>/dev/null || true)"
echo "Use only a disposable local database and test organization."

# Test 1: a concurrent membership downgrade must serialize with registration.
# The harness uses the disposable database owner to model an already-authorized
# membership change; production authorization is covered by the RLS integration tests.
version_one="concurrency-membership-$(date +%s)"
artifact_one="concurrency-membership.bin"
membership_lock_output="$(mktemp)"
membership_lock_marker="$(mktemp)"
rm -f "$membership_lock_marker"
psql "$FT_TEST_DATABASE_URL" -X -v ON_ERROR_STOP=1 \
  -v org="$FT_TEST_ORG_ID" -v actor="$FT_TEST_ACTOR_ID" >"$membership_lock_output" 2>&1 <<SQL &
begin;
update public.organization_memberships
set role='viewer'
where organization_id=:'org'::uuid and user_id=:'actor'::uuid;
\! touch "$membership_lock_marker"
select pg_sleep(5);
commit;
SQL
lock_pid=$!
wait_for_marker "membership-downgrade" "$membership_lock_output" "$lock_pid" "$membership_lock_marker"
membership_output="$(mktemp)"
started=$SECONDS
if run_registration "$version_one" "$artifact_one" "$membership_output"; then
  cat "$membership_output" >&2
  rm -f "$membership_output"
  wait "$lock_pid"
  echo "FAIL: registration succeeded after the actor membership was downgraded" >&2
  exit 1
fi
elapsed=$((SECONDS-started))
wait "$lock_pid"
rm -f "$membership_lock_output" "$membership_lock_marker"
if (( elapsed < 4 )); then
  cat "$membership_output" >&2
  rm -f "$membership_output"
  echo "FAIL: registration did not wait for the membership downgrade lock (elapsed \${elapsed}s)" >&2
  exit 1
fi
if ! grep -q "Actor is not authorized to register releases in this organization" "$membership_output"; then
  cat "$membership_output" >&2
  rm -f "$membership_output"
  echo "FAIL: membership race rejected registration for an unexpected reason" >&2
  exit 1
fi
rm -f "$membership_output"
remaining="$(psql "$FT_TEST_DATABASE_URL" -X -At -v ON_ERROR_STOP=1 \
  -v org="$FT_TEST_ORG_ID" -v version="$version_one" <<'SQL'
select count(*) from public.releases
where organization_id=:'org'::uuid and version=:'version';
SQL
)"
if [[ "$remaining" != "0" ]]; then
  echo "FAIL: rejected membership registration left a release row (count=$remaining)" >&2
  exit 1
fi
echo "PASS: membership downgrade committed first; registration waited, rejected the actor, and rolled back (elapsed \${elapsed}s)"
# Restore the actor for the independent signing-key revocation scenario.
psql "$FT_TEST_DATABASE_URL" -X -v ON_ERROR_STOP=1 \
  -v org="$FT_TEST_ORG_ID" -v actor="$FT_TEST_ACTOR_ID" <<'SQL'
update public.organization_memberships set role='owner'
where organization_id=:'org'::uuid and user_id=:'actor'::uuid;
SQL

# Test 2: if revocation commits while registration waits for the signing-key row,
# the trigger must re-check status and reject the registration atomically.
key_lock_output="$(mktemp)"
key_lock_marker="$(mktemp)"
rm -f "$key_lock_marker"
psql "$FT_TEST_DATABASE_URL" -X -v ON_ERROR_STOP=1 \
  -v org="$FT_TEST_ORG_ID" -v actor="$FT_TEST_ACTOR_ID" \
  -v key="$FT_TEST_KEY_ID" >"$key_lock_output" 2>&1 <<SQL &
begin;
set local role authenticated;
select set_config('request.jwt.claim.role','authenticated',true);
select set_config('request.jwt.claim.sub', :'actor', true);
select public.revoke_signing_key(
  :'org'::uuid,
  :'key'::uuid,
  'Disposable concurrency regression test'
);
\! touch "$key_lock_marker"
select pg_sleep(5);
commit;
SQL
lock_pid=$!
wait_for_marker "key-revocation" "$key_lock_output" "$lock_pid" "$key_lock_marker"
version_two="concurrency-revocation-$(date +%s)"
artifact_two="concurrency-revocation.bin"
output_file="$(mktemp)"
started=$SECONDS
if run_registration "$version_two" "$artifact_two" "$output_file"; then
  cat "$output_file" >&2
  rm -f "$output_file"
  wait "$lock_pid"
  echo "FAIL: registration succeeded despite concurrent key revocation" >&2
  exit 1
fi
elapsed=$((SECONDS-started))
wait "$lock_pid"
rm -f "$key_lock_output" "$key_lock_marker"
if (( elapsed < 4 )); then
  cat "$output_file" >&2
  rm -f "$output_file"
  echo "FAIL: registration did not wait for the key-row lock (elapsed ${elapsed}s)" >&2
  exit 1
fi
if ! grep -q 'Signing key was not active at attestation time' "$output_file"; then
  cat "$output_file" >&2
  rm -f "$output_file"
  echo "FAIL: registration failed for an unexpected reason" >&2
  exit 1
fi
rm -f "$output_file"

# A failed registration must leave no release row behind.
remaining="$(psql "$FT_TEST_DATABASE_URL" -X -At -v ON_ERROR_STOP=1 \
  -v org="$FT_TEST_ORG_ID" -v version="$version_two" <<'SQL'
select count(*) from public.releases
where organization_id=:'org'::uuid and version=:'version';
SQL
)"
if [[ "$remaining" != "0" ]]; then
  echo "FAIL: rejected registration left a release row (count=$remaining)" >&2
  exit 1
fi

echo "PASS: key-revocation race waited, rejected registration, and rolled back the release row (elapsed ${elapsed}s)"
echo "Both concurrency scenarios completed. The disposable signing key is now revoked."

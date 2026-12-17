# Two-session concurrency validation (zero-cost)

The repository includes an opt-in database job inside the existing `.github/workflows/ci.yml`
workflow. This reuses the already-registered CI workflow, avoiding a separate
workflow that GitHub would not expose until it existed on the default branch.

To run it, open **Actions → CI → Run workflow**, select
`feature/atomic-release-registration-locks`, enable
**run_disposable_concurrency**, and start the workflow. The normal CI jobs also
run; the disposable database job runs only when that checkbox is enabled. It
starts local Supabase on the GitHub-hosted runner, applies the selected branch's
migrations, creates synthetic fixtures and a temporary Ed25519 key, runs both
registration races, and discards the database. It requires no Supabase project,
production connection string, repository secret, or committed credential.
GitHub Actions usage limits apply, so do not dispatch it unless you intend to
spend the runner minutes.

The local manual instructions below remain available for a developer who already
has a disposable local Supabase environment.

## Local manual validation

This runbook checks the PostgreSQL row-lock behavior added by
`20261215000400_lock_release_registration_authority.sql` without creating a hosted
Supabase branch. It requires an existing **disposable local PostgreSQL/Supabase database**
with the FirmwareTrust migrations applied. Never run it against production.

## What this validates

- Registration takes `FOR SHARE` on the actor's organization-membership row.
- Attestation creation takes `FOR SHARE` on the active signing-key row.
- Membership changes and key revocation/rotation update those rows and must wait for
  the shared lock to be released.

This is a lock-contention smoke test, not a substitute for the complete integration
suite or a full end-to-end concurrency test through the registration RPC.

## Prerequisites

Use a disposable organization with:
- a test actor who is an owner;
- at least two owners, so the test actor can be demoted without leaving the
  organization ownerless;
- a dedicated active Ed25519 signing key belonging to the same organization.

Set the following environment variables. The database URL must point to local/disposable
PostgreSQL only.

```bash
export FT_TEST_DATABASE_URL='postgresql://...'
export FT_TEST_ORG_ID='...'
export FT_TEST_ACTOR_ID='...'
export FT_TEST_KEY_ID='...'
```

Do not put production credentials in shell history or commit them.

## Test A — shared membership lock vs role downgrade

**Terminal A:** hold a shared row lock for 10 seconds.

```bash
psql "$FT_TEST_DATABASE_URL" -v ON_ERROR_STOP=1 \
  -v org="$FT_TEST_ORG_ID" -v actor="$FT_TEST_ACTOR_ID" <<'SQL'
begin;
select organization_id, user_id, role
from public.organization_memberships
where organization_id = :'org'::uuid and user_id = :'actor'::uuid
for share;
select pg_sleep(10);
commit;
SQL
```

Immediately, in **Terminal B**, attempt the downgrade as the authenticated test owner.
The command should wait for Terminal A to commit.

```bash
time psql "$FT_TEST_DATABASE_URL" -v ON_ERROR_STOP=1 \
  -v org="$FT_TEST_ORG_ID" -v actor="$FT_TEST_ACTOR_ID" <<'SQL'
begin;
set local role authenticated;
select set_config('request.jwt.claim.role', 'authenticated', true);
select set_config('request.jwt.claim.sub', :'actor', true);
update public.organization_memberships
set role = 'admin'
where organization_id = :'org'::uuid and user_id = :'actor'::uuid;
commit;
SQL
```

Expected: Terminal B remains blocked while Terminal A holds the row lock, then
continues after commit. The application membership guard may reject the transition
depending on the disposable fixture's ownership rules. If it succeeds, restore the
actor to owner before continuing, using the authorized owner workflow.

## Test B — shared signing-key lock vs revocation

Use only the dedicated disposable key; successful revocation is irreversible.

**Terminal A:**

```bash
psql "$FT_TEST_DATABASE_URL" -v ON_ERROR_STOP=1 \
  -v org="$FT_TEST_ORG_ID" -v key="$FT_TEST_KEY_ID" <<'SQL'
begin;
select id, status, key_fingerprint
from public.signing_keys
where organization_id = :'org'::uuid and id = :'key'::uuid
  and status = 'active'
for share;
select pg_sleep(10);
commit;
SQL
```

Immediately, in **Terminal B**, call the authorized application RPC from the test
owner's authenticated session:

```bash
time psql "$FT_TEST_DATABASE_URL" -v ON_ERROR_STOP=1 \
  -v org="$FT_TEST_ORG_ID" -v actor="$FT_TEST_ACTOR_ID" \
  -v key="$FT_TEST_KEY_ID" <<'SQL'
begin;
set local role authenticated;
select set_config('request.jwt.claim.role', 'authenticated', true);
select set_config('request.jwt.claim.sub', :'actor', true);
select public.revoke_signing_key(
  :'org'::uuid, :'key'::uuid, 'Disposable concurrency lock test'
);
commit;
SQL
```

Expected: Terminal B waits until Terminal A commits, then revokes the disposable key.
Do not use a real signing key.

## Record the result

For each test, record:
- PostgreSQL version and that the database was disposable/local;
- whether Terminal B blocked until Terminal A committed;
- whether the application guard accepted or rejected the state change;
- sanitized SQLSTATE/error text, if any.

A lock wait confirms the expected PostgreSQL lock conflict. It does not alone prove
that the release-registration RPC and attestation trigger are wired correctly. Keep
the `enterprise_rls_integration.sql` suite as a separate required check.

## Safety

- Never use the production project or production connection string.
- Never use a real customer signing key.
- Do not disable triggers, RLS, or authorization checks.
- If no local database is already available, do not create paid infrastructure for
  this test. The existing Python/Deno CI checks remain independent.


## End-to-end registration race harness

For the stronger test, use
`scripts/test_registration_concurrency.sh`. Unlike the manual lock smoke test above,
this invokes the real `public.register_verified_release` RPC in a second session
while the first session holds the relevant row lock.

It requires a disposable local database with the branch migrations applied, a
disposable organization/project, an owner actor, and a **project-scoped active
Ed25519 test key**. Before starting each registration attempt, the harness waits
for a readiness marker emitted only after the lock-holder session has acquired
the membership or signing-key lock. This avoids relying on a fixed startup delay
that could race with a slow local database connection. The harness performs two cases:

1. It locks the actor's membership row, then registers a release. Registration must
   wait and then commit with an attestation.
2. It locks and revokes the test signing key in an uncommitted transaction, then
   attempts registration. Registration must wait, re-check the key state, reject the
   attestation, and roll back the release row.

Set these variables before running:

```bash
export FT_TEST_DATABASE_URL='postgresql://...'
export FT_TEST_ORG_ID='...'
export FT_TEST_PROJECT_ID='...'
export FT_TEST_ACTOR_ID='...'
export FT_TEST_KEY_ID='...'
export FT_TEST_KEY_FINGERPRINT='0123456789abcdef'
export FT_TEST_ARTIFACT_SHA256='64-character-hex-digest'
export FT_TEST_MANIFEST_SHA256='64-character-hex-digest'
export FT_TEST_SIGNATURE_SHA256='64-character-hex-digest'
bash scripts/test_registration_concurrency.sh
```

The key is intentionally revoked by the second test. Create a fresh disposable key
before rerunning the harness. The script writes two release rows in the disposable
database for its test scenarios. Never run it against production.

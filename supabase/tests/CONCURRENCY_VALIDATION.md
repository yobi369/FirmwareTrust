# Two-session concurrency validation (zero-cost)

This runbook validates the row-locking behavior added by
`20261215000400_lock_release_registration_authority.sql` without creating a hosted
Supabase branch. It requires an existing **disposable local PostgreSQL/Supabase database**
with the FirmwareTrust migrations applied. Do not run against production.

## What this validates

The migration relies on PostgreSQL row locks:

- Registration takes `FOR SHARE` on the actor's organization-membership row.
- Attestation creation takes `FOR SHARE` on the active signing-key row.
- Membership changes and key rotation/revocation update those same rows and must wait
  for the shared lock to be released.

The commands below test the lock conflicts directly. They do not replace the full
`enterprise_rls_integration.sql` test and do not prove end-to-end RPC behavior.

## Prerequisites

Set these values from a disposable local test database. Use a membership belonging to
an owner/admin test actor and an active Ed25519 signing key in the same test organization.
The membership and key must already exist.

```bash
export FT_TEST_DATABASE_URL='postgresql://...'
export FT_TEST_ORG_ID='...'
export FT_TEST_ACTOR_ID='...'
export FT_TEST_KEY_ID='...'
```

Do not put a production connection string in shell history or commit it.

## Test A — registration authority vs membership downgrade

Open **Terminal A** and run:

```bash
psql "$FT_TEST_DATABASE_URL" -v ON_ERROR_STOP=1 \
  -v org="$FT_TEST_ORG_ID" -v actor="$FT_TEST_ACTOR_ID"
```

Then paste:

```sql
begin;
select organization_id, user_id, role
from public.organization_memberships
where organization_id = :'org'::uuid and user_id = :'actor'::uuid
for share;
select pg_sleep(10);
commit;
```

Within those 10 seconds, open **Terminal B** and run:

```bash
time psql "$FT_TEST_DATABASE_URL" -v ON_ERROR_STOP=1 \
  -v org="$FT_TEST_ORG_ID" -v actor="$FT_TEST_ACTOR_ID" \
  -c "update public.organization_memberships
      set role = 'admin'
      where organization_id = :'org'::uuid
        and user_id = :'actor'::uuid;"
```

Expected: Terminal B waits until Terminal A commits, then completes (or the
membership guard rejects the chosen role transition). It must not complete while
Terminal A still holds the row lock.

**Restore the fixture role** after the test if the update succeeded.

## Test B — attestation authority vs signing-key revocation

Use an active key dedicated to this test. Open **Terminal A**:

```bash
psql "$FT_TEST_DATABASE_URL" -v ON_ERROR_STOP=1 \
  -v org="$FT_TEST_ORG_ID" -v key="$FT_TEST_KEY_ID"
```

Then paste:

```sql
begin;
select id, status, key_fingerprint
from public.signing_keys
where organization_id = :'org'::uuid and id = :'key'::uuid
  and status = 'active'
for share;
select pg_sleep(10);
commit;
```

Within those 10 seconds, Terminal B should attempt a controlled key-state update
using the application's authorized key-revocation path (not a direct table update).
For example, from an authenticated test session with an authorized owner/admin claim,
call `public.revoke_signing_key(org_id, key_id, 'Concurrency lock test')`.

Expected: the revocation transaction waits until Terminal A commits. Use a disposable
key because successful revocation is irreversible.

## Record the result

For each test, record:

- Database: local/disposable only (never include credentials).
- PostgreSQL version.
- Whether Terminal B blocked until Terminal A committed.
- Whether the application guard accepted or rejected the eventual state change.
- Any SQLSTATE and sanitized error message.

A lock wait confirms the expected PostgreSQL conflict. It does **not** by itself prove
the registration function and trigger are wired correctly; retain the SQL integration
test for that.

## Safety

- Never use the production project or production connection string.
- Never use a real customer signing key.
- Do not disable triggers, RLS, or authorization checks to make the test pass.
- If you do not already have a local database, do not create paid infrastructure for
  this test. The existing Python/Deno CI checks can continue to run independently.

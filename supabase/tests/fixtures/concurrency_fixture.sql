-- Disposable-only fixture. Run only after the branch migrations in a fresh local Supabase DB.
-- All identifiers are synthetic and scoped to this one ephemeral workflow run.
begin;

insert into auth.users(id, aud, role, email, created_at, updated_at)
values (
  'f1000000-0000-4000-8000-000000000001',
  'authenticated',
  'authenticated',
  'ft-concurrency-owner@example.invalid',
  now(),
  now()
)
on conflict (id) do nothing;

insert into public.organizations(id, name, slug, created_by)
values (
  'f2000000-0000-4000-8000-000000000001',
  'FirmwareTrust Disposable Concurrency Org',
  'ft-concurrency-disposable',
  'f1000000-0000-4000-8000-000000000001'
)
on conflict (id) do nothing;

select set_config('request.jwt.claim.role', 'authenticated', true);
select set_config('request.jwt.claim.sub', 'f1000000-0000-4000-8000-000000000001', true);

insert into public.organization_memberships(organization_id, user_id, role)
values (
  'f2000000-0000-4000-8000-000000000001',
  'f1000000-0000-4000-8000-000000000001',
  'owner'
)
on conflict (organization_id, user_id) do update set role = 'owner';

insert into public.projects(id, organization_id, name, slug, description, created_by)
values (
  'f3000000-0000-4000-8000-000000000001',
  'f2000000-0000-4000-8000-000000000001',
  'Disposable Concurrency Project',
  'ft-concurrency-disposable',
  'Ephemeral fixture for release-registration concurrency validation.',
  'f1000000-0000-4000-8000-000000000001'
)
on conflict (id) do nothing;

insert into public.signing_keys(
  id, organization_id, project_id, key_fingerprint, algorithm,
  public_key_pem, status, created_by
)
values (
  'f4000000-0000-4000-8000-000000000001',
  'f2000000-0000-4000-8000-000000000001',
  'f3000000-0000-4000-8000-000000000001',
  lower(:'key_fingerprint'),
  'Ed25519',
  :'public_key_pem',
  'active',
  'f1000000-0000-4000-8000-000000000001'
);

commit;

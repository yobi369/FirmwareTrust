-- Serialize trusted release registration with membership changes and signing-key revocation.
-- The row locks remain held until the release and its attestation commit or roll back.

create or replace function private.register_verified_release(
  target_org uuid,
  target_project uuid,
  target_version text,
  target_artifact_name text,
  target_artifact_sha256 text,
  target_manifest jsonb,
  target_actor uuid,
  target_key_fingerprint text,
  target_manifest_sha256 text,
  target_signature_sha256 text
)
returns jsonb
language plpgsql
security definer
set search_path=pg_catalog,public,private
as $$
declare
  new_release_id uuid;
  actor_role text;
begin
  if auth.role() is distinct from 'service_role' then
    raise exception 'Trusted registration service required' using errcode='42501';
  end if;

  -- Prevent a concurrent membership downgrade/removal from racing registration.
  select m.role into actor_role
  from public.organization_memberships m
  where m.organization_id=target_org and m.user_id=target_actor
  for share;

  if actor_role is null or actor_role not in ('owner','admin','release_manager','developer') then
    raise exception 'Actor is not authorized to register releases in this organization' using errcode='42501';
  end if;

  if not exists (
    select 1 from public.projects p
    where p.organization_id=target_org and p.id=target_project
  ) then
    raise exception 'Project is not part of the target organization';
  end if;

  insert into public.releases(
    organization_id,project_id,version,artifact_name,artifact_sha256,manifest,status,created_by
  )
  values(
    target_org,target_project,target_version,target_artifact_name,
    lower(target_artifact_sha256),target_manifest,'draft',target_actor
  )
  returning id into new_release_id;

  insert into public.release_verification_attestations(
    organization_id,project_id,release_id,key_fingerprint,algorithm,
    manifest_sha256,signature_sha256,verifier_version
  )
  values(
    target_org,target_project,new_release_id,lower(target_key_fingerprint),'Ed25519',
    lower(target_manifest_sha256),lower(target_signature_sha256),'register-release/v2'
  );

  return jsonb_build_object(
    'release_id',new_release_id,
    'signature_verified',true,
    'attestation_created',true
  );
end;
$$;

create or replace function private.guard_release_verification_attestation()
returns trigger
language plpgsql
security definer
set search_path=public,private
as $$
declare
  rel public.releases%rowtype;
  key_row public.signing_keys%rowtype;
begin
  if auth.role() is distinct from 'service_role' then
    raise exception 'Only the verified release-registration service can create attestations';
  end if;

  select * into rel from public.releases where id=new.release_id;
  if not found then raise exception 'Attested release does not exist'; end if;
  if rel.organization_id is distinct from new.organization_id
     or rel.project_id is distinct from new.project_id then
    raise exception 'Attestation tenant scope does not match its release';
  end if;
  if rel.status<>'draft' then
    raise exception 'Only a newly registered draft can receive its verification attestation';
  end if;
  if rel.manifest->'trust_registry'->>'provider'<>'firmwaretrust'
     or rel.manifest->'trust_registry'->>'organization_id'<>rel.organization_id::text
     or rel.manifest->'trust_registry'->>'project_id'<>rel.project_id::text
     or rel.manifest->'signature'->>'algorithm'<>'Ed25519'
     or lower(rel.manifest->'signature'->>'key_id')<>new.key_fingerprint then
    raise exception 'Attestation does not match the signed manifest trust scope';
  end if;
  if rel.manifest->'artifact'->>'filename'<>rel.artifact_name
     or rel.manifest->'artifact'->>'digest_algorithm'<>'sha256'
     or lower(rel.manifest->'artifact'->>'digest')<>lower(rel.artifact_sha256) then
    raise exception 'Attested artifact metadata does not match the release record';
  end if;

  -- FOR SHARE conflicts with the UPDATE lock taken by key rotation/revocation.
  -- If revocation wins first, this predicate is rechecked and no attestation is created.
  select * into key_row
  from public.signing_keys k
  where k.organization_id=rel.organization_id
    and k.project_id=rel.project_id
    and k.key_fingerprint=new.key_fingerprint
    and k.algorithm='Ed25519'
    and k.status='active'
    and k.valid_from<=new.verified_at
    and (k.valid_until is null or k.valid_until>new.verified_at)
  for share;

  if not found then
    raise exception 'Signing key was not active at attestation time';
  end if;

  return new;
end;
$$;

revoke all on function private.register_verified_release(uuid,uuid,text,text,text,jsonb,uuid,text,text,text) from public,anon,authenticated;
grant execute on function private.register_verified_release(uuid,uuid,text,text,text,jsonb,uuid,text,text,text) to service_role;
revoke all on function private.guard_release_verification_attestation() from public,anon,authenticated,service_role;

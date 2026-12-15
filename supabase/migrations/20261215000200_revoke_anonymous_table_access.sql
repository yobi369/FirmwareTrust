-- Anonymous clients authenticate API tokens through the scoped verification RPC.
-- They do not need direct table or sequence privileges: tenant data access is
-- reserved for authenticated users and protected by organization RLS policies.
--
-- Keep public.verify_api_token(text,text,uuid) executable by anon; it is the
-- deliberate token-authentication entry point. Do not revoke function EXECUTE
-- as part of this migration.

revoke all privileges on all tables in schema public from anon;
revoke all privileges on all sequences in schema public from anon;

-- Application migrations execute as postgres, so tighten the defaults for
-- that object-creating role. The separate Supabase-managed supabase_admin
-- default ACL is not modified here because the migration role is not a member
-- of supabase_admin; application migrations should continue to run as postgres.
alter default privileges for role postgres in schema public
  revoke all on tables from anon;
alter default privileges for role postgres in schema public
  revoke all on sequences from anon;

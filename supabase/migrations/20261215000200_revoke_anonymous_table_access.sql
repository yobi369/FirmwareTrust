-- Anonymous clients authenticate API tokens through the scoped verification RPC.
-- They do not need direct table or sequence privileges: tenant data access is
-- reserved for authenticated users and protected by organization RLS policies.
--
-- Keep public.verify_api_token(text,text,uuid) executable by anon; it is the
-- deliberate token-authentication entry point. Do not revoke function EXECUTE
-- as part of this migration.

revoke all privileges on all tables in schema public from anon;
revoke all privileges on all sequences in schema public from anon;

-- Supabase currently has permissive defaults for objects created by both
-- migration-owner roles. Remove anonymous table/sequence grants for future
-- objects as well, so newly added tables do not silently become Data API
-- reachable by anon.
alter default privileges for role supabase_admin in schema public
  revoke all on tables from anon;
alter default privileges for role postgres in schema public
  revoke all on tables from anon;

alter default privileges for role supabase_admin in schema public
  revoke all on sequences from anon;
alter default privileges for role postgres in schema public
  revoke all on sequences from anon;

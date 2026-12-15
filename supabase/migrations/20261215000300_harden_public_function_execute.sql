-- Public trigger functions are invoked by their table triggers, not by API clients.
-- Remove their direct EXECUTE grants. Trigger execution itself does not require
-- callers to hold EXECUTE on the trigger function.
revoke all on function public.guard_signing_key_lifecycle() from public, anon, authenticated, service_role;
revoke all on function public.prevent_audit_mutation() from public, anon, authenticated, service_role;

-- Fail closed for future application functions created by the postgres migration
-- role. Migrations must explicitly grant EXECUTE to the roles that need each RPC.
alter default privileges for role postgres in schema public
  revoke execute on functions from public;
alter default privileges for role postgres in schema public
  revoke execute on functions from anon;
alter default privileges for role postgres in schema public
  revoke execute on functions from authenticated;
alter default privileges for role postgres in schema public
  revoke execute on functions from service_role;

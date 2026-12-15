-- Run after applying 20261215000200_revoke_anonymous_table_access.sql.
-- Verifies that anon retains the scoped token RPC but has no direct access to
-- application tables or sequences in the public schema.

do $$
declare
  item record;
begin
  for item in
    select c.oid, c.relname
    from pg_class c
    join pg_namespace n on n.oid = c.relnamespace
    where n.nspname = 'public'
      and c.relkind in ('r', 'p', 'v', 'm', 'f')
  loop
    if has_table_privilege('anon', item.oid, 'SELECT')
       or has_table_privilege('anon', item.oid, 'INSERT')
       or has_table_privilege('anon', item.oid, 'UPDATE')
       or has_table_privilege('anon', item.oid, 'DELETE')
       or has_table_privilege('anon', item.oid, 'TRUNCATE')
       or has_table_privilege('anon', item.oid, 'REFERENCES')
       or has_table_privilege('anon', item.oid, 'TRIGGER') then
      raise exception 'anon retains direct table privilege on public.%', item.relname;
    end if;
  end loop;

  for item in
    select c.oid, c.relname
    from pg_class c
    join pg_namespace n on n.oid = c.relnamespace
    where n.nspname = 'public' and c.relkind = 'S'
  loop
    if has_sequence_privilege('anon', item.oid, 'USAGE')
       or has_sequence_privilege('anon', item.oid, 'SELECT')
       or has_sequence_privilege('anon', item.oid, 'UPDATE') then
      raise exception 'anon retains direct sequence privilege on public.%', item.relname;
    end if;
  end loop;

  if not has_function_privilege(
    'anon',
    'public.verify_api_token(text,text,uuid)',
    'EXECUTE'
  ) then
    raise exception 'anon must retain the scoped API-token verification RPC';
  end if;

  if exists (
    select 1
    from pg_proc p
    join pg_namespace n on n.oid = p.pronamespace
    where n.nspname = 'public'
      and has_function_privilege('anon', p.oid, 'EXECUTE')
      and p.proname <> 'verify_api_token'
  ) then
    raise exception 'anon can execute an unexpected public-schema function';
  end if;
end;
$$;

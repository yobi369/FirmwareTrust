-- Prevent an organization from losing its final owner through membership updates.
-- This complements the existing delete guard: owners may transfer ownership,
-- but the last owner cannot demote themselves or move out of the organization.

create or replace function public.guard_membership_changes()
returns trigger
language plpgsql
security definer
set search_path = public
as $function$
declare
  actor_role text;
  remaining_owners integer;
  creator uuid;
begin
  if tg_op = 'INSERT' then
    select role into actor_role
    from public.organization_memberships
    where organization_id = new.organization_id
      and user_id = auth.uid();
    if actor_role is null then
      select created_by into creator
      from public.organizations
      where id = new.organization_id;

      if creator = auth.uid() and new.role = 'owner' then
        return new;
      end if;
    end if;

    if new.role = 'owner' and actor_role is distinct from 'owner' then
      raise exception 'Only an existing owner may appoint another owner';
    end if;

    return new;

  elsif tg_op = 'UPDATE' then
    select role into actor_role
    from public.organization_memberships
    where organization_id = old.organization_id
      and user_id = auth.uid();

    if old.role = 'owner' and actor_role is distinct from 'owner' then
      raise exception 'Only an owner may modify an owner membership';
    end if;

    if new.role = 'owner' and actor_role is distinct from 'owner' then
      raise exception 'Only an owner may appoint another owner';
    end if;

    -- A role downgrade or organization transfer must not strand the old org.
    if old.role = 'owner'
       and (new.role <> 'owner' or new.organization_id <> old.organization_id) then
      -- Serialize owner-removal checks so concurrent demotions/deletions
      -- cannot both observe the other owner and leave the organization empty.
      perform pg_advisory_xact_lock(hashtextextended(old.organization_id::text, 0));

      select count(*) into remaining_owners
      from public.organization_memberships
      where organization_id = old.organization_id
        and role = 'owner'
        and user_id <> old.user_id;

      if remaining_owners = 0 then
        raise exception 'An organization must retain at least one owner';
      end if;
    end if;

    return new;

  elsif tg_op = 'DELETE' then
    select role into actor_role
    from public.organization_memberships
    where organization_id = old.organization_id
      and user_id = auth.uid();

    if old.role = 'owner' and actor_role is distinct from 'owner' then
      raise exception 'Only an owner may remove an owner membership';
    end if;

    if old.role = 'owner' then
      -- Use the same per-organization lock as the UPDATE path.
      perform pg_advisory_xact_lock(hashtextextended(old.organization_id::text, 0));

      select count(*) into remaining_owners
      from public.organization_memberships
      where organization_id = old.organization_id
        and role = 'owner'
        and user_id <> old.user_id;

      if remaining_owners = 0 then
        raise exception 'An organization must retain at least one owner';
      end if;
    end if;

    return old;
  end if;

  return null;
end;
$function$;

-- Version 13 only. Run once in the existing project's SQL editor.
-- Does not recreate venues or change existing membership permissions.
begin;
create table if not exists public.mpt_invites (
  email text not null check (length(email) between 3 and 254 and email = lower(trim(email))),
  target_kind text not null check (target_kind in ('v','o')),
  target_id text not null,
  role text not null check (role in ('manager','staff')),
  user_id uuid references auth.users(id) on delete set null,
  delivery text not null default 'pending' check (delivery in ('pending','sent','failed','revoked')),
  updated_at timestamptz not null default now(),
  primary key (email,target_kind,target_id)
);
alter table public.mpt_invites enable row level security;
revoke all on public.mpt_invites from public, anon, authenticated;
grant select,insert,update,delete on public.mpt_invites to authenticated;
drop policy if exists admin_only on public.mpt_invites;
create policy admin_only on public.mpt_invites for all to authenticated
using (exists (select 1 from public.mpt_admins a where a.user_id = (select auth.uid())))
with check (exists (select 1 from public.mpt_admins a where a.user_id = (select auth.uid())));
-- No general access to auth.users: these functions explicitly require admin membership.
create or replace function public.mpt_invite_lookup(p_email text)
returns table(id uuid, confirmed boolean)
language plpgsql security definer set search_path = '' as $$
begin
  if not exists(select 1 from public.mpt_admins a where a.user_id = auth.uid()) then
    raise exception 'Administrator required' using errcode = '42501';
  end if;
  return query select u.id, u.email_confirmed_at is not null from auth.users u where lower(u.email) = lower(trim(p_email));
end; $$;
revoke all on function public.mpt_invite_lookup(text) from public, anon, authenticated;
grant execute on function public.mpt_invite_lookup(text) to authenticated;
create or replace function public.mpt_invite_status()
returns table(email text,target_kind text,target_id text,role text,delivery text,updated_at timestamptz,confirmed boolean,has_access boolean)
language plpgsql security definer set search_path = '' as $$
begin
  if not exists(select 1 from public.mpt_admins a where a.user_id = auth.uid()) then
    raise exception 'Administrator required' using errcode = '42501';
  end if;
  return query select i.email,i.target_kind,i.target_id,i.role,i.delivery,i.updated_at,
    coalesce(u.email_confirmed_at is not null,false),
    case when i.target_kind='v' then exists(select 1 from public.mpt_venue_members m where m.user_id=i.user_id and m.venue_id=i.target_id)
    else exists(select 1 from public.mpt_organisation_members m where m.user_id=i.user_id and m.organisation_id::text=i.target_id) end
  from public.mpt_invites i left join auth.users u on u.id=i.user_id order by i.updated_at desc;
end; $$;
revoke all on function public.mpt_invite_status() from public, anon, authenticated;
grant execute on function public.mpt_invite_status() to authenticated;
commit;
select 'Invitation setup ready' as result;

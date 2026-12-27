-- PQC Control Plane on Supabase: keep the Control Plane's tables out of Supabase's Data API.
--
-- Supabase grants new tables in `public` to the `anon` and `authenticated` API roles. The anon key
-- is public by design, so without this script anyone holding it could read every tenant's data
-- (including password hashes) through Supabase's REST/GraphQL endpoints.
--
-- Run it in the Supabase SQL Editor BEFORE the first deploy, and again after any upgrade that adds
-- tables. It is idempotent. The Control Plane connects as `postgres`, which owns the tables and is
-- unaffected.

-- 1. Tables the app creates from now on get no API-role grants.
alter default privileges for role postgres in schema public revoke all on tables from anon, authenticated;
alter default privileges for role postgres in schema public revoke all on sequences from anon, authenticated;
alter default privileges for role postgres in schema public revoke all on functions from anon, authenticated;

-- 2. Remove grants on tables that already exist, and enable RLS with no policies (deny by default).
do $$
declare t text;
begin
  foreach t in array array[
    'scans', 'endpoints', 'probe_history', 'waivers', 'vendors', 'attestations', 'agility_policies',
    'reencrypt_jobs', 'runtime_flows', 'canary_runs', 'agent_events', 'alert_webhooks', 'alerts',
    'users', 'sessions', 'organizations', 'memberships', 'api_keys', 'invitations'
  ] loop
    if to_regclass('public.' || t) is not null then
      execute format('revoke all on table public.%I from anon, authenticated', t);
      execute format('alter table public.%I enable row level security', t);
    end if;
  end loop;
end $$;

-- 3. Check: this should return no rows.
select table_name, grantee, privilege_type
from information_schema.role_table_grants
where table_schema = 'public' and grantee in ('anon', 'authenticated')
  and table_name in ('scans', 'endpoints', 'probe_history', 'waivers', 'vendors', 'attestations',
    'agility_policies', 'reencrypt_jobs', 'runtime_flows', 'canary_runs', 'agent_events',
    'alert_webhooks', 'alerts', 'users', 'sessions', 'organizations', 'memberships', 'api_keys',
    'invitations');

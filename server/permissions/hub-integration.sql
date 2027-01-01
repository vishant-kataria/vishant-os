-- Additive, idempotent migration 003 for ../vishant-os Projects database (Phase 6.3 Stage 3).
-- Preserves all existing tables, triggers, views, owner_reserve/owner_accept functions, and native owner_v3 auth.

DO $migration$
BEGIN
  IF to_regclass('public.owner_sessions') IS NULL THEN
    RAISE EXCEPTION 'Expected Projects database with public.owner_sessions initialized';
  END IF;

  ALTER TABLE public.owner_sessions
    ADD COLUMN IF NOT EXISTS hub_session_id uuid,
    ADD COLUMN IF NOT EXISTS hub_session_epoch integer CHECK (hub_session_epoch IS NULL OR hub_session_epoch >= 1);

  CREATE INDEX IF NOT EXISTS owner_sessions_hub_session_idx
    ON public.owner_sessions (hub_session_id)
    WHERE hub_session_id IS NOT NULL;

  CREATE TABLE IF NOT EXISTS public.hub_consumed_grants (
    jti uuid PRIMARY KEY,
    token_type text NOT NULL CHECK (token_type IN ('grant', 'approval')),
    action text,
    session_id uuid NOT NULL,
    consumed_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
  );

  CREATE INDEX IF NOT EXISTS hub_consumed_grants_expires_idx
    ON public.hub_consumed_grants (expires_at);

  REVOKE ALL ON public.hub_consumed_grants FROM PUBLIC;
  ALTER TABLE public.hub_consumed_grants ENABLE ROW LEVEL SECURITY;

  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'site_projects_read') THEN
    REVOKE ALL ON public.hub_consumed_grants FROM site_projects_read;
  END IF;

  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'site_projects_admin') THEN
    REVOKE ALL ON public.hub_consumed_grants FROM site_projects_admin;
    DROP POLICY IF EXISTS hub_consumed_grants_access ON public.hub_consumed_grants;
    CREATE POLICY hub_consumed_grants_access ON public.hub_consumed_grants
      TO site_projects_admin USING (true) WITH CHECK (true);
    GRANT SELECT, INSERT, DELETE ON public.hub_consumed_grants TO site_projects_admin;
    GRANT SELECT (hub_session_id, hub_session_epoch),
          INSERT (hub_session_id, hub_session_epoch)
      ON public.owner_sessions TO site_projects_admin;
  END IF;
END;
$migration$;

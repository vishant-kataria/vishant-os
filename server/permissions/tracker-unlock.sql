-- Apply once, atomically, after tracker.sql. No measurement rows are migrated.
CREATE TABLE public.tracker_sessions (
  digest text PRIMARY KEY CHECK (length(digest) = 64),
  expires_at timestamptz NOT NULL DEFAULT (now() + interval '30 minutes')
);
CREATE TABLE public.tracker_attempts (
  bucket integer PRIMARY KEY CHECK (bucket BETWEEN 0 AND 65535),
  attempts integer NOT NULL,
  reset_at timestamptz NOT NULL
);
REVOKE ALL ON public.tracker_sessions, public.tracker_attempts FROM PUBLIC;
GRANT INSERT (digest), SELECT, DELETE ON public.tracker_sessions TO site_tracker, site_tracker_local;

-- Reserve before scrypt. A bounded set of buckets keeps storage predictable.
CREATE FUNCTION public.tracker_reserve(bucket_id integer) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $reserve$
  WITH reserved AS (
    INSERT INTO public.tracker_attempts AS a VALUES (bucket_id, 1, now() + interval '5 minutes')
    ON CONFLICT (bucket) DO UPDATE SET
      attempts = CASE WHEN a.reset_at <= now() THEN 1 ELSE a.attempts + 1 END,
      reset_at = CASE WHEN a.reset_at <= now() THEN now() + interval '5 minutes' ELSE a.reset_at END
    WHERE a.reset_at <= now() OR a.attempts < 5
    RETURNING 1
  ) SELECT EXISTS (SELECT FROM reserved)
$reserve$;

-- One field, one date. Check expiry in the same statement as the write.
CREATE FUNCTION public.tracker_edit(session_digest text, day_key date, field_name text, entry text)
RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $edit$
  WITH authorized AS (
    SELECT 1 FROM public.tracker_sessions
    WHERE digest = session_digest AND expires_at > now()
      AND field_name IN ('drinks','weights') AND day_key >= DATE '2025-06-19'
      AND day_key <= (now() AT TIME ZONE 'Asia/Kolkata')::date
      AND (entry IS NULL OR length(btrim(entry)) BETWEEN 1 AND 64)
    FOR SHARE
  ), cleared AS (
    UPDATE public.daycount_entries SET
      drinks = CASE WHEN field_name = 'drinks' THEN '[]'::jsonb ELSE drinks END,
      weights = CASE WHEN field_name = 'weights' THEN '[]'::jsonb ELSE weights END
    WHERE date = day_key AND entry IS NULL AND EXISTS (SELECT FROM authorized)
  ), appended AS (
    INSERT INTO public.daycount_entries AS d (date, drinks, weights)
    SELECT day_key,
      CASE WHEN field_name = 'drinks' THEN jsonb_build_array(entry) ELSE '[]'::jsonb END,
      CASE WHEN field_name = 'weights' THEN jsonb_build_array(entry) ELSE '[]'::jsonb END
    FROM authorized WHERE entry IS NOT NULL
    ON CONFLICT (date) DO UPDATE SET
      drinks = coalesce(d.drinks, '[]'::jsonb) || excluded.drinks,
      weights = coalesce(d.weights, '[]'::jsonb) || excluded.weights
    RETURNING 1
  )
  SELECT EXISTS (SELECT FROM authorized) AND (entry IS NULL OR EXISTS (SELECT FROM appended))
$edit$;
REVOKE ALL ON FUNCTION public.tracker_reserve(integer), public.tracker_edit(text,date,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.tracker_reserve(integer), public.tracker_edit(text,date,text,text) TO site_tracker, site_tracker_local;
REVOKE EXECUTE ON FUNCTION public.site_append_day(date,text,text) FROM site_tracker, site_tracker_local;
REVOKE UPDATE (drinks,weights) ON public.daycount_entries FROM site_tracker_local;

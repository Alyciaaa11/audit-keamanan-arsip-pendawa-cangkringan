-- Priority 3: additive migration. Run once in Supabase SQL Editor as postgres.
BEGIN;
CREATE TABLE public.document_registry (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    sha256 text NOT NULL UNIQUE CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    file_name text NOT NULL,
    file_name_key text NOT NULL,
    file_size bigint NOT NULL CHECK (file_size BETWEEN 1 AND 52428800),
    format text NOT NULL,
    category text NOT NULL DEFAULT 'Lainnya',
    sensitivity text NOT NULL DEFAULT 'Belum diklasifikasi' CHECK (sensitivity IN ('Belum diklasifikasi','Publik','Internal','Rahasia')),
    storage_path text NOT NULL UNIQUE,
    registered_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX document_registry_name_idx ON public.document_registry(file_name_key);
CREATE TABLE public.audit_logs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    document_id uuid REFERENCES public.document_registry(id) ON DELETE RESTRICT,
    actor_id text NOT NULL,
    actor_role text NOT NULL CHECK (actor_role IN ('security_admin','security_analyst')),
    action text NOT NULL,
    status text NOT NULL,
    message text NOT NULL,
    details jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_logs_created_idx ON public.audit_logs(created_at DESC);
CREATE INDEX audit_logs_document_idx ON public.audit_logs(document_id,created_at DESC);
CREATE TABLE public.network_scan_history (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_id text NOT NULL,
    source text NOT NULL CHECK (source IN ('simulation','upload')),
    source_label text NOT NULL,
    summary jsonb NOT NULL,
    configuration jsonb NOT NULL DEFAULT '{}'::jsonb,
    result_data jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX network_scan_created_idx ON public.network_scan_history(created_at DESC);
ALTER TABLE public.document_registry ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.network_scan_history ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.document_registry, public.audit_logs, public.network_scan_history FROM PUBLIC, anon, authenticated, service_role;
GRANT SELECT, INSERT ON public.document_registry, public.audit_logs, public.network_scan_history TO service_role;
GRANT UPDATE (category, sensitivity, updated_at) ON public.document_registry TO service_role;
-- No direct anon/authenticated policies: custom app authentication, server-side authorization required.
INSERT INTO storage.buckets (id, name, public, file_size_limit)
VALUES ('secure-documents', 'secure-documents', false, 52428800);
COMMIT;

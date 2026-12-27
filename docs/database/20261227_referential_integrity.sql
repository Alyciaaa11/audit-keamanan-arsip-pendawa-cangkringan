BEGIN;

SET LOCAL lock_timeout = '3s';
SET LOCAL statement_timeout = '45s';

-- 1. Alternate key pengguna
ALTER TABLE public.security_users
ADD COLUMN id_text TEXT
GENERATED ALWAYS AS (id::text) STORED NOT NULL;

ALTER TABLE public.security_users
ADD CONSTRAINT security_users_id_text_unique
UNIQUE (id_text);

-- 2. Composite reference key
ALTER TABLE public.file_hash_registry
ADD CONSTRAINT file_hash_registry_reference_unique
UNIQUE (file_name_key, sha256);

-- 3. Relasi pengguna dan dokumen
ALTER TABLE public.document_registry
ADD CONSTRAINT document_registry_registered_by_fkey
FOREIGN KEY (registered_by)
REFERENCES public.security_users (id_text)
ON UPDATE RESTRICT
ON DELETE RESTRICT;

-- 4. Relasi pengguna dan audit log
ALTER TABLE public.audit_logs
ADD CONSTRAINT audit_logs_actor_id_fkey
FOREIGN KEY (actor_id)
REFERENCES public.security_users (id_text)
ON UPDATE RESTRICT
ON DELETE RESTRICT;

-- 5. Relasi pengguna dan network scan
ALTER TABLE public.network_scan_history
ADD CONSTRAINT network_scan_history_actor_id_fkey
FOREIGN KEY (actor_id)
REFERENCES public.security_users (id_text)
ON UPDATE RESTRICT
ON DELETE RESTRICT;

-- 6. Relasi dokumen dan referensi hash
ALTER TABLE public.document_registry
ADD CONSTRAINT document_registry_hash_reference_fkey
FOREIGN KEY (file_name_key, sha256)
REFERENCES public.file_hash_registry (
    file_name_key,
    sha256
)
ON UPDATE RESTRICT
ON DELETE RESTRICT;

-- 7. Penambahan indeks
CREATE INDEX document_registry_registered_by_idx
ON public.document_registry (registered_by);

CREATE INDEX audit_logs_actor_id_idx
ON public.audit_logs (actor_id);

CREATE INDEX network_scan_history_actor_id_idx
ON public.network_scan_history (actor_id);

COMMIT;
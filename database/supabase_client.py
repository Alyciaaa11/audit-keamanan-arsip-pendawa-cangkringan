import os

import streamlit as st


def get_secret_or_env(name: str) -> str:
    try:
        value = st.secrets.get(name)
        if value:
            return str(value).strip()
    except Exception:
        pass
    return os.getenv(name, "").strip()


@st.cache_resource(show_spinner=False)
def get_cloud_client():
    url = get_secret_or_env("SUPABASE_URL")
    # Registry writes require a server-side service-role key. Never fall back to
    # the public anon key: its RLS permissions are intentionally different.
    key = get_secret_or_env("SUPABASE_SERVICE_ROLE_KEY")
    if not url or not key:
        return None
    try:
        from supabase import create_client
        return create_client(url, key)
    except ImportError as exc:
        raise RuntimeError(
            "Paket supabase belum terpasang. Jalankan: pip install supabase"
        ) from exc

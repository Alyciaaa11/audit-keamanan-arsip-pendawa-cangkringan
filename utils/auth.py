
"""Autentikasi dan kontrol sesi pengguna Agribusiness Secure Archive."""

import base64
from pathlib import Path
import hashlib
import hmac
import re
import secrets
import time

import streamlit as st

from database.supabase_client import get_cloud_client


PBKDF2_ITERATIONS = 600_000


def get_auth_config():
    """Membaca konfigurasi autentikasi dari Streamlit secrets."""
    try:
        return st.secrets.get("auth", {})
    except Exception:
        return {}


def hash_password(password: str):
    """Membuat salt dan password hash menggunakan PBKDF2-SHA256."""
    salt = secrets.token_bytes(16)

    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
    )

    return salt.hex(), password_hash.hex()


def verify_password(password: str, salt: str, stored_hash: str) -> bool:
    """Memverifikasi password menggunakan PBKDF2-SHA256."""
    try:
        salt_bytes = bytes.fromhex(salt)
        expected_hash = bytes.fromhex(stored_hash)

        actual_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt_bytes,
            PBKDF2_ITERATIONS,
        )

        return hmac.compare_digest(actual_hash, expected_hash)

    except (ValueError, TypeError):
        return False


def register_user(username, display_name, password, role, admin_code=""):
    """Registrasi mandiri dinonaktifkan untuk prototipe internal."""
    raise PermissionError("Registrasi mandiri dinonaktifkan. Hubungi pengelola sistem.")


def authenticate(username: str, password: str):
    """Memeriksa username dan password dari database."""

    client = get_cloud_client()

    if client is None:
        raise RuntimeError("Koneksi database belum tersedia.")

    username_key = username.strip().lower()

    result = (
        client.table("security_users")
        .select("id,username,display_name,role,salt,password_hash")
        .eq("username_key", username_key)
        .limit(1)
        .execute()
    )

    if not result.data:
        return None

    user = result.data[0]

    if user["role"] not in ("security_admin", "security_analyst"):
        return None

    if not verify_password(
        password,
        user["salt"],
        user["password_hash"],
    ):
        return None

    return {
        "user_id": user["id"],
        "username": user["username"],
        "display_name": user["display_name"],
        "role": user["role"],
    }


def logout():
    """Mengakhiri sesi pengguna."""

    from database.persistence import audit
    try: audit('logout','success','Pengguna keluar')
    except Exception: pass
    st.session_state.clear()
    st.session_state["main_navigation"] = "Dashboard"

def render_login():
    """Halaman login untuk akun yang telah disediakan pengelola."""
    background = Path(__file__).resolve().parents[1] / "assets" / "images" / "login_background.jpg"
    image_css = ""
    if background.is_file():
        encoded = base64.b64encode(background.read_bytes()).decode("ascii")
        image_css = f'background-image: linear-gradient(rgba(20,40,26,.20), rgba(20,40,26,.35)), url("data:image/jpeg;base64,{encoded}");'
    st.markdown("""
    <style>
    .stApp { background-color: #DDE9D5; """ + image_css + """
      background-size: cover; background-position: center; background-attachment: fixed; }
    [data-testid="stHeader"] { background: transparent !important; }
    [data-testid="stMainBlockContainer"] { max-width: 460px; min-height: 90vh;
      display: flex; flex-direction: column; justify-content: center;
      padding: 4rem 1rem 2rem; }
    [data-testid="stForm"] { background: rgba(246,247,239,.95);
      backdrop-filter: blur(14px); border: 1px solid rgba(255,255,255,.8);
      border-radius: 24px; padding: 1.8rem; box-shadow: 0 16px 55px rgba(20,40,26,.28); }
    .login-brand { text-align:center; color:#294B36; margin-bottom: .7rem; }
    .login-brand h2 { color:#294B36 !important; font-size:1.65rem; line-height:1.2; margin:.65rem 0; }
    .login-brand p { color:#456344; font-size:.88rem; line-height:1.5; }
    .login-emblem { width:54px; height:54px; margin:auto; display:grid; place-items:center;
      border-radius:16px; background:#DDE9D5; }
    [data-testid="stForm"] label, [data-testid="stForm"] label p { color:#294B36 !important; font-weight:600; }
    [data-testid="stForm"] [data-baseweb="input"] { background:#fff; border:1px solid #A8C3A0; border-radius:10px; }
    [data-testid="stForm"] [data-baseweb="input"]:focus-within { border-color:#294B36 !important; box-shadow:0 0 0 2px rgba(41,75,54,.20); }
    [data-testid="stForm"] [data-testid="stAlert"] { border-radius:12px; }
    [data-testid="stForm"] [data-testid="stAlert"] p { font-size:1rem !important; line-height:1.5; }
    [data-testid="stForm"] [data-testid="stAlert"] [data-baseweb="notification"] { padding:1rem; }
    [data-testid="stForm"] input { color:#294B36 !important; background:#fff !important; }
    [data-testid="stForm"] [data-baseweb="input"] button { color:#294B36; background:#fff; }
    [data-testid="stFormSubmitButton"] button { background:#294B36 !important; color:white !important;
      border:1px solid #294B36; border-radius:10px; min-height:44px; font-weight:650; transition:background .2s; }
    [data-testid="stFormSubmitButton"] button:hover { background:#456344 !important; }
    [data-testid="stFormSubmitButton"] button:focus-visible { outline:3px solid #C69B50; outline-offset:3px; }
    @media(max-width:600px) { [data-testid="stForm"] { padding:1.2rem; } }
    </style>
    """, unsafe_allow_html=True)
    with st.form("security_login_form"):
        st.markdown("""
        <div class="login-brand">
          <div class="login-emblem"><svg width="32" height="32" viewBox="0 0 32 32" aria-hidden="true"><path d="M16 3L27 7V15C27 22 22 27 16 30C10 27 5 22 5 15V7Z" fill="#294B36"/><path d="M10 16L14 20L22 11" stroke="#DDE9D5" stroke-width="3" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg></div>
          <h2>Agribusiness<br>Secure Archive</h2>
          <p>Sistem Keamanan Arsip Digital Mitra Tani<br>Desa Cangkringan</p>
        </div>
        """, unsafe_allow_html=True)
        username = st.text_input("Username", placeholder="Masukkan username")
        password = st.text_input("Password", type="password", placeholder="Masukkan password")
        submitted = st.form_submit_button("Login", use_container_width=True)
        feedback = st.empty()
        st.markdown('<p style="text-align:center;color:#456344;font-size:.78rem;margin-top:.5rem">Akses khusus pengguna berwenang.<br>Hubungi pengelola untuk akun baru.</p>', unsafe_allow_html=True)

    if submitted:
        try:
            user = authenticate(username, password)

            if user:
                st.session_state["authenticated"] = True
                st.session_state["current_user"] = user
                st.session_state["last_activity"] = time.time()
                from database.persistence import audit
                try: audit('login','success','Pengguna masuk')
                except Exception:
                    feedback.warning('**Login berhasil, tetapi audit gagal disimpan.**')
                else:
                    feedback.success('**Login berhasil!** Selamat datang. Mengarahkan ke Dashboard...')
                time.sleep(1.5)
                st.rerun()
            else:
                feedback.error("**Login gagal!**\n\nUsername atau password tidak valid. Silakan coba kembali.")

        except Exception:
            feedback.error(
                "**Login belum dapat diproses.**\n\n"
                "Periksa koneksi database atau hubungi pengelola."
            )

def require_auth():
    """Memastikan pengguna sudah login dan sesi masih berlaku."""

    if not st.session_state.get("authenticated", False):
        render_login()
        st.stop()

    auth_config = get_auth_config()

    timeout_minutes = int(
        auth_config.get("session_timeout_minutes", 60)
    )

    last_activity = st.session_state.get("last_activity", 0)

    if time.time() - last_activity > timeout_minutes * 60:
        logout()
        st.warning("Sesi Anda telah berakhir. Silakan login kembali.")
        render_login()
        st.stop()

    st.session_state["last_activity"] = time.time()

    return st.session_state.get("current_user")


def has_role(*allowed_roles):
    """Memeriksa apakah pengguna memiliki salah satu role tertentu."""

    user = st.session_state.get("current_user", {})

    return user.get("role") in allowed_roles

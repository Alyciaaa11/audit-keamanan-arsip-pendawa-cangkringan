"""Administrator UI for controlled account provisioning."""
import streamlit as st

from utils import user_management


def render_user_management():
    if not st.session_state.get("authenticated") or (
        st.session_state.get("current_user") or {}
    ).get("role") != "security_admin":
        return

    st.markdown("### Manajemen Pengguna")
    st.caption("Pembuatan akun internal khusus Security Admin. Registrasi publik tetap dinonaktifkan.")

    with st.form("managed_user_create", clear_on_submit=True):
        username = st.text_input("Username akun baru", max_chars=64, key="managed_username")
        display_name = st.text_input("Nama lengkap", max_chars=100, key="managed_display_name")
        role_label = st.selectbox(
            "Hak akses akun baru", ["Security Analyst", "Security Admin"],
            key="managed_role",
        )
        password = st.text_input(
            "Password awal (15–128 karakter)", type="password", max_chars=128,
            key="managed_password",
        )
        confirm = st.text_input(
            "Ulangi password awal", type="password", max_chars=128,
            key="managed_confirm",
        )
        admin_password = st.text_input(
            "Konfirmasi password akun administrator Anda", type="password", max_chars=1024,
            key="managed_admin_password",
        )
        st.caption("Gunakan password unik. Sampaikan kepada pemilik akun melalui kanal pribadi yang aman.")
        confirmed = st.checkbox("Saya telah memvalidasi pengguna dan hak aksesnya.", key="managed_approved")
        submit = st.form_submit_button("Buat akun")

    if submit:
        if not confirmed:
            st.error("Validasi identitas dan hak akses pengguna terlebih dahulu.")
        elif password != confirm:
            st.error("Konfirmasi password awal tidak cocok.")
        else:
            role = "security_admin" if role_label == "Security Admin" else "security_analyst"
            try:
                with st.spinner("Memproses akun..."):
                    recorded = user_management.create_managed_user(
                        username, display_name, password, role, admin_password
                    )
                if recorded:
                    st.success("Akun berhasil dibuat. Aktivitas tercatat pada Audit & Keamanan.")
                else:
                    st.warning("Akun dibuat, tetapi audit penyelesaian gagal. Laporkan kepada pengelola; jangan membuat ulang akun.")
            except (user_management.UserManagementError, PermissionError) as exc:
                st.error(str(exc))
            except Exception:
                st.error("Hasil belum dapat dipastikan. Periksa daftar pengguna sebelum mencoba lagi.")

    st.markdown("#### Daftar pengguna")
    try:
        users = user_management.list_managed_users()
    except (user_management.UserManagementError, PermissionError) as exc:
        st.error(str(exc))
    except Exception:
        st.error("Daftar pengguna belum dapat dibaca.")
    else:
        if users:
            role_labels = {"security_admin": "Security Admin", "security_analyst": "Security Analyst"}
            st.dataframe(
                [
                    {
                        "Username": user["username"],
                        "Nama": user["display_name"],
                        "Hak akses": role_labels.get(user["role"], "Tidak diketahui"),
                        "Dibuat": user["created_at"],
                    }
                    for user in users
                ],
                hide_index=True,
                use_container_width=True,
            )
        else:
            st.info("Belum ada pengguna terdaftar.")

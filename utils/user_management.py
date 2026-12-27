"""Server-side account provisioning for authorized administrators only."""
import re

from database import persistence
from utils.auth import hash_password, verify_password


ROLES = ("security_analyst", "security_admin")
PUBLIC_COLUMNS = "id,username,display_name,role,created_at"


class UserManagementError(RuntimeError):
    """Safe message that may be displayed to an administrator."""


def _admin_context():
    try:
        client, user = persistence.context()
    except PermissionError as exc:
        raise PermissionError("Login administrator diperlukan.") from exc
    except Exception as exc:
        raise UserManagementError("Koneksi database tidak tersedia.") from exc
    if user.get("role") != "security_admin":
        raise PermissionError("Fitur ini khusus Security Admin.")
    return client, user


def _admin_record(client, user, *, credentials=False):
    # Recheck the stored role rather than trusting only the session role.
    columns = "id,role,salt,password_hash" if credentials else "id,role"
    try:
        records = (
            client.table("security_users").select(columns)
            .eq("id", user["user_id"]).limit(1).execute().data
        ) or []
    except Exception as exc:
        raise UserManagementError("Identitas administrator belum dapat diperiksa.") from exc
    if not records or records[0].get("role") != "security_admin":
        raise PermissionError("Akun ini tidak lagi berwenang mengelola pengguna.")
    return records[0]


def list_managed_users():
    """Return non-credential metadata, only after server-side authorization."""
    client, user = _admin_context()
    _admin_record(client, user)
    result = []
    offset = 0
    try:
        while True:
            rows = (
                client.table("security_users").select(PUBLIC_COLUMNS)
                .order("id").range(offset, offset + 499).execute().data
            ) or []
            # Return an allowlisted projection even if the server sends extra fields.
            fields = PUBLIC_COLUMNS.split(",")
            result.extend({key: row.get(key) for key in fields} for row in rows)
            if len(rows) < 500:
                return result
            offset += 500
    except Exception as exc:
        raise UserManagementError("Daftar pengguna belum dapat dibaca.") from exc


def _validate(username, display_name, password, role):
    username = username.strip()
    display_name = display_name.strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{2,63}", username):
        raise UserManagementError(
            "Username harus 3–64 karakter; gunakan huruf, angka, titik, garis bawah, atau tanda hubung."
        )
    if not (
        1 <= len(display_name) <= 100
        and any(char.isalnum() for char in display_name)
        and all(char.isalnum() or char in " .'-" for char in display_name)
    ):
        raise UserManagementError("Nama pengguna tidak valid (maksimal 100 karakter).")
    if role not in ROLES:
        raise UserManagementError("Role tidak valid.")
    if not 15 <= len(password) <= 128 or password.isspace():
        raise UserManagementError("Password baru harus 15–128 karakter.")
    return username, display_name


def _audit(action, status, message, username=None, role=None):
    # Never log either password, the hash, or the salt.
    details = {}
    if username is not None:
        details["target_username"] = username
    if role is not None:
        details["target_role"] = role
    persistence.audit(action, status, message, details=details)


def create_managed_user(username, display_name, password, role, admin_password):
    """Provision a new account without enabling self-registration.

    Returns True if the completion audit was recorded, False if the account
    was created but the completion audit failed. An intent audit is mandatory
    before insertion. These calls are not a single database transaction.
    """
    client, actor = _admin_context()
    if not isinstance(admin_password, str) or not (1 <= len(admin_password) <= 1024):
        raise PermissionError("Konfirmasi password administrator diperlukan.")
    record = _admin_record(client, actor, credentials=True)
    if not verify_password(admin_password, record["salt"], record["password_hash"]):
        try:
            _audit("user_create", "denied", "Konfirmasi administrator gagal")
        except Exception:
            pass
        raise PermissionError("Konfirmasi password administrator tidak valid.")
    username, display_name = _validate(username, display_name, password, role)
    if password == admin_password:
        raise UserManagementError("Password akun baru harus berbeda dari password administrator.")
    username_key = username.lower()
    try:
        existing = (
            client.table("security_users").select("id")
            .eq("username_key", username_key).limit(1).execute().data
        )
    except Exception as exc:
        raise UserManagementError("Username belum dapat diperiksa.") from exc
    if existing:
        raise UserManagementError("Username sudah terdaftar.")

    salt, password_hash = hash_password(password)
    payload = {
        "username": username,
        "username_key": username_key,
        "display_name": display_name,
        "role": role,
        "salt": salt,
        "password_hash": password_hash,
    }
    try:
        _audit("user_create", "requested", "Pembuatan akun dimulai", username, role)
    except Exception as exc:
        raise UserManagementError("Audit tidak tersedia. Akun belum dibuat.") from exc
    try:
        # INSERT only. The unique username_key constraint handles concurrent requests.
        # No credential representation is returned by the API.
        client.table("security_users").insert(payload, returning="minimal").execute()
    except Exception as exc:
        duplicate = str(getattr(exc, "code", "")) == "23505"
        try:
            _audit("user_create", "failed" if duplicate else "unknown",
                   "Pembuatan akun tidak dapat dikonfirmasi", username, role)
        except Exception:
            pass
        if duplicate:
            raise UserManagementError("Username sudah terdaftar.") from exc
        raise UserManagementError(
            "Hasil pembuatan akun belum dapat dipastikan. Periksa daftar pengguna sebelum mencoba lagi."
        ) from exc

    try:
        _audit("user_create", "success", "Akun pengguna dibuat", username, role)
    except Exception:
        return False
    return True

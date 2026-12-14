
"""Layanan arsip yang menggabungkan hashing, identitas, dan registry."""

from modules.archive.hashing import calculate_sha256
from modules.archive.identifiers import filename_key
from database.supabase_client import get_cloud_client
from database.archive_repository import (
    find_cloud_record,
    save_initial_hash as repository_save_initial_hash,
    validate_file_against_cloud,
)


class StoredUpload:
    """Adapter ringan agar bytes tersimpan dapat dipakai seperti UploadedFile."""

    def __init__(self, name: str, content: bytes):
        self.name = name
        self._content = content

    def getvalue(self) -> bytes:
        return self._content


def register_initial_hash(
    client,
    filename,
    sha256_hash,
    file_size,
    current_user,
    *, data,
):
    if not current_user or current_user.get("role") not in ('security_admin','security_analyst'):
        raise PermissionError(
            "Akses ditolak. Hanya pengguna berwenang "
            "yang boleh mendaftarkan hash awal."
        )

    from modules.archive.malware import scan_document
    from modules.archive.validation import validate_document
    if len(data) != file_size or calculate_sha256(data) != sha256_hash:
        raise ValueError("Hash atau ukuran tidak sesuai dokumen.")
    if scan_document(data) != 'clean':
        raise ValueError("Pemindaian malware tidak lolos.")
    if not validate_document(filename, data)['valid']:
        raise ValueError("Dokumen tidak valid.")
    return repository_save_initial_hash(
        client,
        filename,
        sha256_hash,
        file_size,
    )
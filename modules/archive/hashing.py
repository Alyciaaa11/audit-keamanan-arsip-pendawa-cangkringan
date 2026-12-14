"""Primitive hashing untuk pemeriksaan integritas arsip."""
import hashlib


def calculate_sha256(content: bytes) -> str:
    """Hitung digest SHA-256 dari bytes file."""
    if not isinstance(content, (bytes, bytearray, memoryview)):
        raise TypeError("Konten file harus berupa bytes.")
    return hashlib.sha256(bytes(content)).hexdigest()

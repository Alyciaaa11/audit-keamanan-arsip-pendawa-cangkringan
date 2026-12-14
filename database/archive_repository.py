from modules.archive.identifiers import filename_key


def find_cloud_record(client, filename: str):
    result = (
        client.table("file_hash_registry")
        .select("id,file_name,file_name_key,sha256,created_at")
        .eq("file_name_key", filename_key(filename))
        .limit(1)
        .execute()
    )
    return result.data[0] if result.data else None


def save_initial_hash(client, filename: str, sha256_hash: str, file_size: int):
    from pathlib import Path

    existing = find_cloud_record(client, filename)
    if existing:
        if existing["sha256"].lower() == sha256_hash.lower():
            return "same", existing
        return "conflict", existing

    same_hash = find_hash_record(client, sha256_hash)
    if same_hash:
        return "same", same_hash

    record = {
        "file_name": Path(filename).name,
        "file_name_key": filename_key(filename),
        "sha256": sha256_hash,
        "file_size": int(file_size),
    }
    try:
        client.table("file_hash_registry").insert(record).execute()
    except Exception:
        existing = find_cloud_record(client, filename)
        if existing and existing["sha256"].lower() == sha256_hash.lower():
            return "same", existing
        if existing:
            return "conflict", existing
        raise
    return "saved", find_cloud_record(client, filename)


def validate_file_against_cloud(client, filename: str, sha256_hash: str):
    record = find_cloud_record(client, filename)

    if not record:
        # File baru belum memiliki referensi hash tepercaya.
        return False, "new", None

    if record["sha256"].lower() == sha256_hash.lower():
        return True, "match", record

    return False, "mismatch", record

def find_hash_record(client, digest):
    result = client.table('file_hash_registry').select('id,file_name,file_name_key,sha256,created_at').eq('sha256',digest).limit(1).execute()
    return result.data[0] if result.data else None


def classify_reference(name, digest, by_name, by_hash):
    if by_name and by_name['sha256'].lower() != digest.lower():
        return 'Hash berbeda', by_name
    if by_name:
        return 'Terverifikasi', by_name
    if by_hash:
        return 'Isi identik / nama berbeda', by_hash
    return 'Baru', None

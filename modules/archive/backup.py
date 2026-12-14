"""Bounded, authenticated encrypted export; verification never writes to production."""
import hashlib
import io
import json
import os
import zipfile
from datetime import datetime, timezone
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b'ASA-BACKUP-1\x00'
LIMIT = 64 * 1024 * 1024
TABLES = ('document_registry', 'file_hash_registry', 'audit_logs', 'network_scan_history')

def key(password, salt):
    if len(password) < 16:
        raise ValueError('Gunakan passphrase minimal 16 karakter.')
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode())

def encode(tables, download, password):
    if set(tables) != set(TABLES):
        raise ValueError('Tabel backup tidak lengkap.')
    buf = io.BytesIO()
    total = 0
    with zipfile.ZipFile(buf, 'w', compression=zipfile.ZIP_STORED) as z:
        for table, records in tables.items():
            data = json.dumps(records, ensure_ascii=False).encode()
            total += len(data)
            if total > LIMIT: raise ValueError('Backup melebihi batas 64 MiB.')
            z.writestr(f'tables/{table}.json', data)
        seen = set()
        for r in tables['document_registry']:
            digest = r['sha256']
            if len(digest)!=64 or any(c not in '0123456789abcdef' for c in digest) or digest in seen:
                raise ValueError('Referensi dokumen tidak valid.')
            seen.add(digest)
            total += r['file_size']
            if total > LIMIT: raise ValueError('Backup melebihi batas 64 MiB.')
            data = download(r['storage_path'])
            if len(data)!=r['file_size'] or hashlib.sha256(data).hexdigest()!=digest:
                raise ValueError('Integritas dokumen berbeda; backup dibatalkan.')
            z.writestr(f'documents/{digest}', data)
        z.writestr('manifest.json', json.dumps({'version':1,'created_at':datetime.now(timezone.utc).isoformat()}))
    salt, nonce = os.urandom(16), os.urandom(12)
    return MAGIC + salt + nonce + AESGCM(key(password,salt)).encrypt(nonce,buf.getvalue(),MAGIC)

def verify(blob, password):
    if not blob.startswith(MAGIC) or len(blob)>LIMIT+1024*1024:
        raise ValueError('Format atau ukuran backup tidak valid.')
    p=len(MAGIC); salt=blob[p:p+16]; nonce=blob[p+16:p+28]
    raw=AESGCM(key(password,salt)).decrypt(nonce,blob[p+28:],MAGIC)
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        names=z.namelist()
        if len(names)!=len(set(names)) or sum(i.file_size for i in z.infolist())>LIMIT+1024*1024:
            raise ValueError('Arsip tidak valid.')
        tables={t:json.loads(z.read(f'tables/{t}.json')) for t in TABLES}
        expected={'manifest.json',*(f'tables/{t}.json' for t in TABLES)}
        for r in tables['document_registry']:
            path=f"documents/{r['sha256']}"
            data=z.read(path)
            if len(data)!=r['file_size'] or hashlib.sha256(data).hexdigest()!=r['sha256']:
                raise ValueError('Integritas backup berbeda.')
            expected.add(path)
        if set(names)!=expected: raise ValueError('Isi backup tidak sesuai manifest.')
        return {t:len(v) for t,v in tables.items()}

def export_admin(password):
    from database.persistence import context, admin, audit
    c,u=context()
    if not admin(u): raise PermissionError('Khusus Admin.')
    tables={}
    for t in TABLES:
        records=[]
        for offset in range(0,100000,500):
            batch=c.table(t).select('*').order('id').range(offset,offset+499).execute().data or []
            records.extend(batch)
            if len(batch)<500: break
        else: raise ValueError('Terlalu banyak baris untuk backup prototipe.')
        tables[t]=records
    blob=encode(tables,c.storage.from_('secure-documents').download,password)
    audit('backup','success','Backup terenkripsi disiapkan')
    return blob

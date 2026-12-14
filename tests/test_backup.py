import hashlib
import pytest
from modules.archive.backup import TABLES, encode, verify

def sample():
    data=b'dummy document'; digest=hashlib.sha256(data).hexdigest()
    tables={t:[] for t in TABLES}
    tables['document_registry']=[dict(sha256=digest,file_size=len(data),storage_path=digest)]
    return tables,data

def test_roundtrip():
    t,d=sample(); b=encode(t,lambda _:d,'dummy passphrase 123')
    assert d not in b
    assert verify(b,'dummy passphrase 123')['document_registry']==1

def test_wrong_password_and_tamper():
    t,d=sample(); b=encode(t,lambda _:d,'dummy passphrase 123')
    with pytest.raises(Exception): verify(b,'wrong passphrase 123')
    with pytest.raises(Exception): verify(b[:-1]+bytes([b[-1]^1]),'dummy passphrase 123')

def test_corrupt_source():
    t,d=sample()
    with pytest.raises(ValueError): encode(t,lambda _:b'changed','dummy passphrase 123')

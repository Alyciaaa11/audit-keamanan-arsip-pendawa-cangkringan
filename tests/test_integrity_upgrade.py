from database.archive_repository import classify_reference
from modules.archive import malware
from unittest.mock import patch
from types import SimpleNamespace


def test_reference_cases():
    r={'sha256':'a'*64}
    assert classify_reference('x','a'*64,r,r)[0]=='Terverifikasi'
    assert classify_reference('y','a'*64,None,r)[0]=='Isi identik / nama berbeda'
    assert classify_reference('x','b'*64,r,None)[0]=='Hash berbeda'
    assert classify_reference('y','b'*64,None,None)[0]=='Baru'


def test_scan_fail_closed():
    with patch.object(malware.shutil,'which',return_value=None), patch.dict(malware.os.environ,{},clear=True):
        assert malware.scan_document(b'test')=='unavailable'


def test_scan_codes():
    with patch.object(malware.shutil,'which',return_value='clamscan'), patch.dict(malware.os.environ,{},clear=True):
        for code,status in [(0,'clean'),(1,'detected'),(2,'unavailable')]:
            with patch.object(malware, '_database', return_value=malware.Path('/test-db')), patch.object(malware.subprocess,'run',return_value=SimpleNamespace(returncode=code)):
                assert malware.scan_document(b'test')==status

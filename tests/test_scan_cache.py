from types import SimpleNamespace
from modules.archive import malware as m


def test_clean_cache_and_invalidation(tmp_path, monkeypatch):
    exe = tmp_path / 'clamscan'
    exe.write_bytes(b'executable')
    db = tmp_path / 'daily.cvd'
    db.write_bytes(b'database')
    monkeypatch.setenv('CLAMSCAN_PATH', str(exe))
    monkeypatch.setattr(m, '_database', lambda: tmp_path)
    monkeypatch.setattr(m, '_CACHE', m.OrderedDict())
    calls = []
    monkeypatch.setattr(m.subprocess, 'run', lambda *a, **k: calls.append(a) or SimpleNamespace(returncode=0))
    assert m.scan_document(b'a') == 'clean'
    assert m.scan_document(b'a') == 'clean'
    assert len(calls) == 1
    assert m.scan_document(b'b') == 'clean'
    db.write_bytes(b'updated database')
    assert m.scan_document(b'a') == 'clean'
    assert len(calls) == 3
    monkeypatch.setattr(m, '_CACHE_TTL', 0)
    assert m.scan_document(b'a') == 'clean'
    assert len(calls) == 4
    monkeypatch.setattr(m, '_database', lambda: None)
    assert m.scan_document(b'a') == 'unavailable'


def test_nonclean_not_cached(tmp_path, monkeypatch):
    exe = tmp_path / 'clamscan'
    exe.write_bytes(b'executable')
    monkeypatch.setenv('CLAMSCAN_PATH', str(exe))
    monkeypatch.setattr(m, '_database', lambda: tmp_path)
    monkeypatch.setattr(m, '_CACHE', m.OrderedDict())
    codes = iter([1, 2, 0])
    monkeypatch.setattr(m.subprocess, 'run', lambda *a, **k: SimpleNamespace(returncode=next(codes)))
    assert m.scan_document(b'a') == 'detected'
    assert m.scan_document(b'a') == 'unavailable'
    assert m.scan_document(b'a') == 'clean'

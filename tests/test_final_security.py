from unittest.mock import Mock
import pytest
from utils import auth
from database import persistence
from modules.archive import backup, malware, service


def test_registration_disabled(monkeypatch):
    client = Mock()
    monkeypatch.setattr(auth, 'get_cloud_client', client)
    for role in ('security_admin', 'security_analyst'):
        with pytest.raises(PermissionError):
            auth.register_user('new', 'New User', 'long-password', role)
    client.assert_not_called()


def test_staff_backup_denied(monkeypatch):
    client = Mock()
    monkeypatch.setattr(persistence, 'context', lambda: (client, {'role':'security_analyst'}))
    with pytest.raises(PermissionError):
        backup.export_admin('test-passphrase-only')
    assert not client.mock_calls


@pytest.mark.parametrize('verdict', ['detected', 'unavailable'])
def test_storage_blocked(monkeypatch, verdict):
    client = Mock()
    audit = Mock()
    monkeypatch.setattr(persistence, 'context', lambda: (client, {'role':'security_admin'}))
    monkeypatch.setattr(persistence, 'audit', audit)
    monkeypatch.setattr(malware, 'scan_document', lambda data: verdict)
    with pytest.raises(ValueError):
        persistence.save_document('test.txt', b'test', 'txt', 'Lainnya', 'Internal')
    assert not client.mock_calls
    assert audit.call_args.args[:2] == ('malware_scan', verdict)


def test_baseline_blocked(monkeypatch):
    save = Mock()
    monkeypatch.setattr(service, 'repository_save_initial_hash', save)
    monkeypatch.setattr(malware, 'scan_document', lambda data: 'detected')
    with pytest.raises(ValueError):
        service.register_initial_hash(Mock(), 'test.txt', service.calculate_sha256(b'test'), 4, {'role':'security_analyst'}, data=b'test')
    save.assert_not_called()

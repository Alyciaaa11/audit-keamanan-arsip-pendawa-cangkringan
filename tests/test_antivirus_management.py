from unittest.mock import patch
from types import SimpleNamespace
from modules.archive import malware as m


def test_missing_database_blocks_scan():
    with patch.object(m.shutil, 'which', return_value='clamscan'), patch.object(m, '_database', return_value=None), patch.object(m.subprocess, 'run') as run:
        assert m.scan_document(b'test') == 'unavailable'
        run.assert_not_called()


def test_managed_initialization_and_reuse(tmp_path):
    def update(*args, **kwargs):
        for name in ('main', 'daily', 'bytecode'):
            (tmp_path / (name + '.cvd')).write_bytes(b'mock')
        return SimpleNamespace(returncode=0)
    with patch.dict(m.os.environ, {}, clear=True), patch.object(m.os, 'name', 'posix'), patch.object(m, '_DB', tmp_path), patch.object(m, '_last_success', None), patch.object(m, '_last_failure', None), patch.object(m.shutil, 'which', return_value='freshclam'), patch.object(m.subprocess, 'run', side_effect=update) as run:
        assert m._database() == tmp_path
        assert m._database() == tmp_path
        assert run.call_count == 1
        m._last_success -= m._UPDATE + 1
        assert m._database() == tmp_path
        assert run.call_count == 2


def test_failed_update_cooldown(tmp_path):
    with patch.dict(m.os.environ, {}, clear=True), patch.object(m.os, 'name', 'posix'), patch.object(m, '_DB', tmp_path), patch.object(m, '_last_success', None), patch.object(m, '_last_failure', None), patch.object(m.shutil, 'which', return_value='freshclam'), patch.object(m.subprocess, 'run', return_value=SimpleNamespace(returncode=1)) as run:
        assert m._database() is None
        assert m._database() is None
        assert run.call_count == 1

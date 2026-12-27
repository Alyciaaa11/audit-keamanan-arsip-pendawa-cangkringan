import os
import warnings
import time
from datetime import datetime, timezone
from types import SimpleNamespace
import pytest
from database import persistence
from utils import auth, user_management
from streamlit.testing.v1 import AppTest

warnings.filterwarnings("ignore")
APP = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app.py")
PAGES = ["Dashboard", "Digital Archive & Integrity", "Document Analytics", "Network Log Forensics", "Audit & Keamanan", "Settings"]


@pytest.fixture(autouse=True)
def isolated_database(monkeypatch):
    # In-memory test double: never contact the real Supabase project.
    tables = {}
    class Query:
        def __init__(self, table):
            self.table = table
            self.record = None
        def insert(self, record):
            self.record = record
            return self
        def execute(self):
            if self.record is not None:
                entries = tables.setdefault(self.table, [])
                entries.insert(0, dict(self.record, id=str(len(entries)+1),
                    created_at=datetime.now(timezone.utc).isoformat()))
            return SimpleNamespace(data=list(tables.get(self.table, [])))
    client = SimpleNamespace(table=lambda name: Query(name))
    def rows(table, *args, **kwargs):
        return [dict(r, actor_name=r.get('details', {}).get('actor_name', 'Test Admin'))
                for r in tables.get(table, [])]
    monkeypatch.setattr(persistence, 'get_cloud_client', lambda: client)
    monkeypatch.setattr(persistence, 'rows', rows)
    monkeypatch.setattr(persistence, 'inventory', lambda: [])
    monkeypatch.setattr(persistence, 'project_summary', lambda: (0, 0, 0))
    monkeypatch.setattr(auth, 'get_auth_config', lambda: {})
    monkeypatch.setattr(user_management, 'list_managed_users', lambda: [])
    return tables


def goto(at, page):
    at.sidebar.button(key=f"nav_{page}").click().run()
    assert not at.exception, [e.value for e in at.exception]


def new_app():
    at = AppTest.from_file(APP, default_timeout=120)
    at.session_state['authenticated'] = True
    at.session_state['current_user'] = dict(user_id='test-admin', username='test_admin', display_name='Test Admin', role='security_admin')
    at.session_state['last_activity'] = time.time()
    at.run()
    assert not at.exception, [e.value for e in at.exception]
    return at


def test_all_pages_load_and_switch_repeatedly():
    at = new_app()
    for _ in range(2):
        for page in PAGES:
            goto(at, page)


def test_scan_goes_to_dashboard_notifications_only(isolated_database):
    at = new_app()
    goto(at, "Network Log Forensics")
    assert len(isolated_database['network_scan_history']) == 1
    assert isolated_database['network_scan_history'][0]['source'] == 'simulation'
    goto(at, "Dashboard")
    text = " ".join(m.value for m in at.markdown)
    assert "network_scan" in text
    # The simulation notice now uses Markdown/HTML for the custom icon.
    assert any(
        "pemindaian log jaringan simulasi (Tab 3), bukan log nyata." in m.value
        for m in at.markdown
    ), "Dashboard must identify simulated network logs explicitly"
    goto(at, "Network Log Forensics")
    assert len(isolated_database['network_scan_history']) == 1
    assert len([e for e in isolated_database['audit_logs'] if e['action']=='network_scan']) == 1


def test_simulation_banner_present():
    at = new_app()
    goto(at, "Network Log Forensics")
    assert any("MODE SIMULASI" in w.value for w in at.warning)
    assert not any("Safe" in str(m.delta) for m in at.metric)


def test_filters_work_and_persist_across_menus():
    at = new_app()
    goto(at, "Network Log Forensics")
    total = int(at.session_state["network_scan"].summary["total_events"])
    status = [m for m in at.multiselect if m.label.startswith("Status")][0]
    status.set_value(["Failed"]).run()
    assert not at.exception
    cap = [c.value for c in at.caption if "Menampilkan" in c.value][0]
    n_failed = int(at.session_state["network_scan"].summary["n_failed"])
    assert f"**{n_failed:,}** dari {total:,}" in cap
    mode = [r for r in at.radio if r.label == "Status anomali"][0]
    mode.set_value("Hanya anomali").run()
    assert not at.exception
    goto(at, "Settings")
    goto(at, "Network Log Forensics")
    status = [m for m in at.multiselect if m.label.startswith("Status")][0]
    assert status.value == ["Failed"]
    assert [r for r in at.radio if r.label == "Status anomali"][0].value == "Hanya anomali"
    # reset
    [b for b in at.button if b.key == "net_reset_filters"][0].click().run()
    assert not at.exception
    assert [r for r in at.radio if r.label == "Status anomali"][0].value == "Semua"


def test_empty_filter_result_does_not_crash():
    at = new_app()
    goto(at, "Network Log Forensics")
    [m for m in at.multiselect if m.label == "Jenis aktivitas"][0].set_value([]).run()
    assert not at.exception
    [m for m in at.multiselect if m.label == "Jenis aktivitas"][0].set_value(["Login"]).run()
    [r for r in at.radio if r.label == "Status anomali"][0].set_value("Hanya normal").run()
    [m for m in at.multiselect if m.label.startswith("Hanya yang")][0].set_value(["Gagal beruntun"]).run()
    assert not at.exception


def test_rescan_with_new_settings_adds_new_notification(isolated_database):
    at = new_app()
    goto(at, "Network Log Forensics")
    [s for s in at.slider if s.label.startswith("Sensitivitas")][0].set_value(6).run()
    [b for b in at.button if b.key == "net_run_scan"][0].click().run()
    assert not at.exception
    assert len(isolated_database["network_scan_history"]) == 2
    assert len([e for e in isolated_database["audit_logs"] if e["action"] == "network_scan"]) == 2
    assert at.session_state["dashboard_network_anomalies"] == at.session_state["network_scan"].summary["n_anomalies"]


def test_upload_source_without_file_shows_error_not_crash():
    at = new_app()
    goto(at, "Network Log Forensics")
    [r for r in at.radio if r.label == "Sumber data log"][0].set_value("Unggah log CSV/Excel").run()
    [b for b in at.button if b.key == "net_run_scan"][0].click().run()
    assert not at.exception
    assert any("Belum ada file log" in e.value for e in at.error)


def test_unauthenticated_session_has_no_navigation():
    at = AppTest.from_file(APP, default_timeout=120).run()
    assert not at.exception
    assert not any((b.key or '').startswith('nav_') for b in at.sidebar.button)
    assert any(t.label == 'Password' for t in at.text_input)


def test_settings_exposes_account_form_only_to_admin():
    at = new_app()
    goto(at, "Settings")
    assert any(t.label == "Username akun baru" for t in at.text_input)
    assert any(t.label == "Konfirmasi password akun administrator Anda" for t in at.text_input)

    at = AppTest.from_file(APP, default_timeout=120)
    at.session_state['authenticated'] = True
    at.session_state['current_user'] = dict(
        user_id='test-analyst', username='test_analyst',
        display_name='Test Analyst', role='security_analyst')
    at.session_state['last_activity'] = time.time()
    at.session_state['main_navigation'] = "Settings"
    at.run()
    assert not at.exception, [e.value for e in at.exception]
    assert not any(b.key == "nav_Settings" for b in at.sidebar.button)
    assert not any(t.label == "Username akun baru" for t in at.text_input)

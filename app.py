"""Agribusiness Secure Archive — aplikasi utama Streamlit."""
from datetime import datetime
from zoneinfo import ZoneInfo
from html import escape
from pathlib import Path
from base64 import b64encode

import pandas as pd
import streamlit as st
from utils.ui_icons import icon_html

from modules.archive.service import StoredUpload
from views.network_page import render_network_page
from utils.notifications import add_dashboard_notification as _add_notification
from utils.state import initialize_session_state
from views.archive_page import render_archive_page
from views.audit_page import render_audit_page
from views.document_page import render_document_page
from utils.auth import require_auth, logout, has_role


st.set_page_config(page_title="Agribusiness Secure Archive", layout="wide")
initialize_session_state(st)

current_user = require_auth()
from database.persistence import inventory, rows, project_summary
try:
    permanent = inventory()
    st.session_state["project_summary"] = project_summary()
    events = rows('audit_logs')
    scans = rows('network_scan_history', 'id,created_at,actor_id,source,summary')
    st.session_state['dashboard_files'] = {r['sha256']:r for r in permanent}
    st.session_state['dashboard_verified_files'] = {r['sha256'] for r in permanent if r['integrity_status']=='Terverifikasi'}
    st.session_state['dashboard_notifications'] = [{'time':pd.Timestamp(e['created_at']).tz_convert('Asia/Jakarta').strftime('%d-%m-%Y %H:%M WIB'),'message':str(e['actor_name'])+' · '+e['action']+' · '+e['status'],'category':'warning' if e['status']=='Hash berbeda' else 'info'} for e in reversed(events[:20])]
    st.session_state.setdefault('dashboard_network_anomalies',None)
    st.session_state.setdefault('dashboard_network_source',None)
    if scans:
        st.session_state['dashboard_network_anomalies']=scans[0]['summary']['n_anomalies']
        st.session_state['dashboard_network_source']=scans[0]['source']
except Exception:
    st.error('Data permanen tidak dapat dimuat. Periksa koneksi database.')
    st.stop()


def add_dashboard_notification(message, category="info"):
    """Adapter agar seluruh modul menulis ke satu riwayat notifikasi."""
    _add_notification(st, message, category)


st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&display=swap');
:root {
  --sage-bg: #F6F7EF;
  --sage-soft: #DDE9D5;
  --sage: #567D46;
  --sage-dark: #294B36;
  --sage-text: #465D49;
  --sage-border: #D4E0CE;
}
html, body, [class*="css"] { font-family: 'DM Sans', sans-serif; }
.stApp { background: linear-gradient(135deg, #F6F7EF 0%, #F6F7EF 55%, #F6F7EF 100%); color: var(--sage-dark); }
/* Reserve space below Streamlit's native top bar so app controls never sit underneath it. */
.block-container { padding-top: 4.6rem !important; padding-bottom: 2.5rem; max-width: 1500px; }
[data-testid="stHeader"] {
  height: 3.75rem;
  background: rgba(246,247,239,.97) !important;
  border-bottom: 1px solid #D4E0CE;
  z-index: 100;
}
[data-testid="stToolbar"] { z-index: 101; }
[data-testid="stDecoration"] { background: #567D46 !important; }
/* Give the app's own header row enough vertical breathing room. */
.main .block-container > div:first-child { padding-top: .2rem; }

h1, h2, h3 { color: var(--sage-dark) !important; letter-spacing: -0.025em; }
h1 { font-size: 2rem !important; font-weight: 700 !important; }
h2 { font-size: 1.45rem !important; font-weight: 700 !important; }
h3 { font-size: 1.12rem !important; font-weight: 650 !important; }
[data-testid="stCaptionContainer"] { color: var(--sage-text); }
[data-testid="stTabs"] [data-baseweb="tab-list"] { gap: .55rem; background: rgba(221,233,213,.8); padding: .45rem; border: 1px solid var(--sage-border); border-radius: 16px; }
[data-testid="stTabs"] button[role="tab"] { border-radius: 11px; padding: .65rem 1rem; color: #465D49; font-weight: 600; border: 0; }
[data-testid="stTabs"] button[role="tab"][aria-selected="true"] { background: #fff; color: #294B36; box-shadow: 0 2px 10px rgba(41,75,54,.12); }
[data-testid="stTabs"] [data-baseweb="tab-highlight"] { background: #6d9873; height: 0; }
[data-testid="stMetric"] { background: rgba(255,255,255,.94); border: 1px solid var(--sage-border); padding: 1.05rem 1.1rem; border-radius: 17px; box-shadow: 0 5px 18px rgba(39,78,48,.055); }
[data-testid="stMetricLabel"] { color: var(--sage-text); font-weight: 600; }
[data-testid="stMetricValue"] { color: #294B36; font-weight: 700; }
[data-testid="stVerticalBlockBorderWrapper"] { border-color: var(--sage-border) !important; border-radius: 17px !important; }
[data-testid="stSidebar"] {
  background: linear-gradient(180deg, #294B36 0%, #294B36 100%);
  border-right: 1px solid var(--sage-border);
  min-width: 285px !important;
}
[data-testid="stSidebar"] > div:first-child { padding: 1.2rem .85rem 1.5rem; }
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p { font-size: 1rem; line-height: 1.45; }
[data-testid="stSidebar"] [role="radiogroup"] { gap: .42rem; }
[data-testid="stSidebar"] [role="radiogroup"] label {
  padding: .72rem .7rem !important;
  border-radius: 12px !important;
  min-height: 48px;
  align-items: center !important;
  font-size: 1rem !important;
  font-weight: 550;
}
[data-testid="stSidebar"] [role="radiogroup"] label p { font-size: 1rem !important; }
[data-testid="stSidebar"] [role="radiogroup"] label:has(input:checked) {
  background: #567D46 !important;
  border: 1px solid #739568 !important;
}

[data-testid="stSidebar"] h2, [data-testid="stSidebar"] h3 { color: #294B36 !important; }
.stButton > button, .stDownloadButton > button { border-radius: 11px; border: 1px solid #B9CDB3; background: #DDE9D5; color: #294B36; font-weight: 650; transition: all .18s ease; }
.stButton > button:hover, .stDownloadButton > button:hover { background: #567D46; border-color: #567D46; color: #294B36; }
[data-testid="stFileUploader"] section { background: rgba(255,255,255,.75); border: 1.5px dashed #A8C3A0; border-radius: 15px; }
[data-testid="stDataFrame"], [data-testid="stTable"] { border: 1px solid var(--sage-border); border-radius: 13px; overflow: hidden; }
[data-testid="stAlert"] { border-radius: 13px; }
hr { border-color: var(--sage-border); }
[data-testid="stButton"] button { min-height: 2.45rem; }
[data-testid="stSidebar"] [data-testid="stRadio"] { margin-top: .3rem; }
[data-testid="stSidebar"] [data-testid="stRadio"] label { color: #294B36; }
@media (max-width: 768px) {
  .block-container { padding: 4.25rem .8rem 2rem !important; }
  h1 { font-size: 1.6rem !important; }
  [data-testid="stTabs"] [data-baseweb="tab-list"] { gap: .15rem; }
  [data-testid="stTabs"] button[role="tab"] { padding: .55rem .55rem; font-size: .82rem; }
}

[data-testid="stSidebar"] { background: #294B36 !important; min-width: 0 !important; }
[data-testid="stSidebar"] p, [data-testid="stSidebar"] h3, [data-testid="stSidebar"] label, [data-testid="stSidebar"] [data-testid="stCaptionContainer"] { color: #F6F7EF !important; }
[data-testid="stSidebar"] [role="radiogroup"] label { border: 1px solid transparent; width: 100%; cursor: pointer; }
[data-testid="stSidebar"] [role="radiogroup"] label:hover { background: #3B6044; }
/* Navigation: keep native radio input, show only its text container. */
[data-testid="stSidebar"] [role="radiogroup"] {
  align-items: stretch !important;
}
[data-testid="stSidebar"] [role="radiogroup"] label {
  display: flex !important;
  width: 100% !important;
  box-sizing: border-box !important;
  position: relative;
}
[data-testid="stSidebar"] [role="radiogroup"] label:focus-within {
  outline: 2px solid #A8C3A0;
  outline-offset: 2px;
}
[data-testid="stSidebar"] button { background: #3B6044; color: #FFFFFF; border-color: #739568; }
[data-testid="stSidebar"] button:hover { background: #567D46; color: #FFFFFF; }
[data-testid="stSidebar"] hr { border-color: #739568; }
[data-testid="stMetric"] { min-height: 110px; border-top: 3px solid #A8C3A0; }
[data-testid="stMetricValue"] { font-size: 2rem; }
[data-testid="stMetricLabel"] p { white-space: normal; }
[data-testid="stVerticalBlockBorderWrapper"] { background: #FFFFFF; }
.stButton > button, .stDownloadButton > button { background: #294B36; color: #FFFFFF; border-color: #294B36; }
.stButton > button:hover, .stDownloadButton > button:hover { background: #567D46; color: #FFFFFF; }
[data-testid="stFileUploader"] section { background: #FFFFFF; }
[data-testid="stSidebar"] [data-testid="stSidebarCollapseButton"] button { color: #FFFFFF; }


/* Distinct logout action, scoped to its widget key. */
[data-testid="stSidebar"] .st-key-logout_button button {
    background: #DDE9D5 !important;
    border: 1px solid #A8C3A0 !important;
    color: #294B36 !important;
    border-radius: 10px !important;
    min-height: 44px !important;
    width: 100% !important;
}
[data-testid="stSidebar"] .st-key-logout_button button p {
    color: #294B36 !important;
    font-weight: 650 !important;
}
[data-testid="stSidebar"] .st-key-logout_button button:hover {
    background: #A8C3A0 !important;
}
[data-testid="stSidebar"] .st-key-logout_button button:focus-visible {
    outline: 2px solid #F6F7EF !important;
}

/* Native navigation buttons, scoped to the sidebar navigation container. */
[data-testid="stSidebar"] .st-key-sidebar_navigation button {
    width: 100% !important;
    min-height: 48px !important;
    justify-content: flex-start !important;
    text-align: left !important;
    border-radius: 12px !important;
    padding: .65rem .7rem !important;
    background: transparent !important;
    border: 1px solid transparent !important;
    color: #F6F7EF !important;
}
[data-testid="stSidebar"] .st-key-sidebar_navigation button p { color: #F6F7EF !important; text-align: left !important; }
/* Stretch the inner Markdown label, not just the outer button. */
[data-testid="stSidebar"] .st-key-sidebar_navigation button [data-testid="stMarkdownContainer"] {
    width: 100% !important;
    flex: 1 1 auto !important;
    text-align: left !important;
}
[data-testid="stSidebar"] .st-key-sidebar_navigation button > div {
    width: 100% !important;
    justify-content: flex-start !important;
    text-align: left !important;
}
[data-testid="stSidebar"] .st-key-sidebar_navigation button p {
    width: 100% !important;
    margin: 0 !important;
    text-align: left !important;
}

[data-testid="stSidebar"] .st-key-sidebar_navigation button:hover { background: #3B6044 !important; }
[data-testid="stSidebar"] .st-key-sidebar_navigation button[kind="primary"],
[data-testid="stSidebar"] .st-key-sidebar_navigation button[data-testid="stBaseButton-primary"] {
    background: #567D46 !important;
    border-color: #739568 !important;
}
[data-testid="stSidebar"] .st-key-sidebar_navigation button:focus-visible { outline: 2px solid #DDE9D5 !important; }

</style>
""", unsafe_allow_html=True)

# Background khusus halaman setelah autentikasi, dengan fallback ivory.
_dashboard_bg = Path(__file__).resolve().parent / "assets" / "images" / "all_dashboard_background.webp"
if _dashboard_bg.is_file():
    _bg_encoded = b64encode(_dashboard_bg.read_bytes()).decode("ascii")
    st.markdown("""<style>
    .stApp {
      background: linear-gradient(rgba(246,247,239,.84), rgba(246,247,239,.84)), url('data:image/webp;base64,""" + _bg_encoded + """') center center / cover no-repeat fixed !important;
    }
    [data-testid="stAppViewContainer"], [data-testid="stMain"] { background: transparent !important; }
    [data-testid="stSidebar"] { background: #294B36 !important; }
    [data-testid="stMetric"], [data-testid="stVerticalBlockBorderWrapper"] { background: #FFFFFF !important; }
    </style>""", unsafe_allow_html=True)

# =========================================================
# NAVIGASI UTAMA
# ===================================
# ======================

with st.sidebar:
    st.markdown("""
    <div style="display:flex;align-items:center;gap:12px;padding:8px 6px 22px;">
      <div style="width:44px;height:44px;border-radius:14px;background:#567D46;color:#FFFFFF;display:flex;align-items:center;justify-content:center;font-size:25px;font-weight:600;">🛡</div>
      <div style="font-size:1.08rem;font-weight:750;color:#FFFFFF;line-height:1.3;">Agribusiness<br>Secure Archive</div>
    </div>
    """, unsafe_allow_html=True)

    # IDENTITAS PENGGUNA DAN LOGOUT
    st.markdown("---")
    st.markdown(f'<h3>{icon_html("people_icon", 24)}Akun Pengguna</h3>', unsafe_allow_html=True)
    st.write(f"**{current_user['display_name']}**")

    role_label = {
        "security_admin": "Security Administrator",
        "security_analyst": "Security Analyst",
    }

    st.caption(role_label.get(current_user["role"], "Security Team"))

    st.button(
        "Logout",
        use_container_width=True,
        on_click=logout,
        key="logout_button",
    )

    st.markdown("---")

    # NAVIGASI BERDASARKAN ROLE
    if current_user["role"] == "security_admin":
        available_pages = [
            "Dashboard",
            "Digital Archive & Integrity",
            "Document Analytics",
            "Network Log Forensics",
            "Audit & Keamanan",
            "Settings",
        ]
    else:
        available_pages = [
            "Dashboard",
            "Digital Archive & Integrity",
            "Document Analytics",
            "Network Log Forensics",
            "Audit & Keamanan",
        ]

    # Pastikan halaman aktif tersedia untuk role pengguna
    if st.session_state.get("main_navigation") not in available_pages:
        st.session_state["main_navigation"] = "Dashboard"

    def select_navigation(page):
        if page in available_pages:
            st.session_state["main_navigation"] = page

    nav_labels = {
        "Dashboard": "⌂   Dashboard",
        "Digital Archive & Integrity": "▱   Digital Archive & Integrity",
        "Document Analytics": "▥   Document Analytics",
        "Network Log Forensics": "⌘   Network Log Forensics",
        "Audit & Keamanan": "▤   Audit & Keamanan",
        "Settings": "⚙   Settings",
    }
    with st.container(key="sidebar_navigation"):
        for page in available_pages:
            st.button(
                nav_labels[page],
                key=f"nav_{page}",
                type="primary" if st.session_state["main_navigation"] == page else "secondary",
                use_container_width=True,
                on_click=select_navigation,
                args=(page,),
            )
    selected_page = st.session_state["main_navigation"]

head_title, head_spacer, head_notifications, head_settings = st.columns([5, 3, 0.8, 0.8])
with head_title:
    st.markdown("<div style='padding-top:8px;font-weight:700;font-size:1.08rem;color:#294B36;'>Agribusiness Secure Archive</div>", unsafe_allow_html=True)


def toggle_notifications():
    st.session_state["show_notifications"] = not st.session_state.get("show_notifications", False)
    st.session_state["main_navigation"] = "Dashboard"


def go_to_settings():
    if current_user["role"] == "security_admin":
        st.session_state["main_navigation"] = "Settings"


with head_notifications:
    st.button("♧", help="Lihat notifikasi", key="header_notifications", on_click=toggle_notifications)
with head_settings:
    if current_user["role"] == "security_admin":
        st.button("⚙", help="Buka pengaturan", key="header_settings", on_click=go_to_settings)


# =========================================================
# DASHBOARD UTAMA
# =========================================================
if selected_page == "Dashboard":
    st.title("Dashboard")
    st.markdown(f"""
    <div style="
        background: #DDE9D5;
        border: 1px solid #D4E0CE;
        border-radius: 20px;
        padding: 25px 28px;
        margin: .3rem 0 1.2rem;
        box-shadow: 0 7px 22px rgba(41,75,54,.06);
    ">
        <div style="font-size:1.55rem;font-weight:750;color:#294B36;">
            {icon_html("plant_icon", 32)} Welcome back, {escape(current_user['display_name'])}!
        </div>
        <div style="color:#465D49;margin-top:8px;max-width:700px;">
            Pantau integritas dokumen digital dan aktivitas keamanan dalam satu dashboard.
        </div>
    </div>
    """, unsafe_allow_html=True)

    # =========================================
    # AMBIL DATA RINGKASAN DARI SESSION STATE
    # =========================================
    files = st.session_state["dashboard_files"]
    verified_files = st.session_state["dashboard_verified_files"]

    total_files = len(files)

    # Hanya hitung file terverifikasi yang masih tercatat sebagai arsip.
    total_verified = len(set(files.keys()) & set(verified_files))

    network_anomalies = st.session_state['dashboard_network_anomalies']
    total_files, total_verified, production_label = st.session_state["project_summary"]
    production_help = 'Jumlah format dokumen yang tercatat di database.'
    anomaly_display = 'Belum dipindai' if network_anomalies is None else str(network_anomalies)
    anomaly_help = 'Indikasi anomali log jaringan, bukan bukti kebocoran.'

    # =========================================
    # LAYOUT UTAMA DASHBOARD
    # =========================================
    left, right = st.columns([1.5, 1], gap="large")

    with left:
        st.markdown("### Ringkasan Project — Seluruh Pengguna")
        st.caption("Statistik agregat seluruh pengguna; akses isi dokumen tetap dibatasi.")

        st.caption(f"Dokumen yang dapat Anda akses: {len(files)}")
        metric1, metric2 = st.columns(2)
        metric3, metric4 = st.columns(2)

        metric1.metric(
            "Total Files",
            total_files,
            help="Jumlah arsip unik yang diproses di database."
        )

        metric2.metric(
            "Integrity Verified",
            f"{total_verified} / {total_files}",
            help=(
                "Jumlah arsip yang telah cocok dengan hash referensi "
                "manual atau hash tepercaya di cloud."
            )
        )

        metric3.metric(
            "Document Formats",
            production_label,
            help=production_help
        )

        metric4.metric(
            "Detected Anomalies",
            anomaly_display,
            help=anomaly_help
        )

        st.caption(
            "Catatan: data dan riwayat pada ringkasan ini mengikuti "
            "aktivitas yang tersimpan di database."
        )

        if (
            network_anomalies is not None
            and st.session_state.get("dashboard_network_source") == "simulation"
        ):
            st.markdown(
                f'<div style="font-size:.85rem;color:#465D49;">{icon_html("trigger_icon", 19)} '
                f'{network_anomalies} dari angka Detected Anomalies berasal dari '
                'pemindaian log jaringan simulasi (Tab 3), bukan log nyata.</div>',
                unsafe_allow_html=True,
            )


    with right:
        st.markdown("### Notifications")

        notifications = st.session_state.get(
            "dashboard_notifications", []
        )

        # Satu kotak riwayat dengan area scroll tetap.
        with st.container(height=440, border=True):
            if not notifications:
                st.caption(
                    "Belum ada notifikasi. Aktivitas akan muncul "
                    "di sini setelah arsip diproses atau analisis dijalankan."
                )
            else:
                for event in reversed(notifications):
                    category = event.get("category", "info")

                    if category == "success":
                        icon = "✅"
                    elif category == "warning":
                        icon = icon_html("trigger_icon", 20)
                    else:
                        icon = icon_html("notification_icon", 20)

                    st.caption(event.get("time", "--:--:--"))
                    st.markdown(
                        f"{icon} <strong>{escape(str(event['message']))}</strong>",
                        unsafe_allow_html=True,
                    )
                    st.divider()

# =========================================================
# ROUTING HALAMAN
# =========================================================
archive_file = None
if st.session_state.get("saved_archive_bytes") is not None:
    archive_file = StoredUpload(
        st.session_state.get("saved_archive_name") or "uploaded_file.csv",
        st.session_state["saved_archive_bytes"],
    )
reference_hash = st.session_state.get("trusted_reference_hash", "")

if selected_page == "Digital Archive & Integrity":
    archive_file, reference_hash = render_archive_page(
        add_dashboard_notification,
        current_user,
    )

elif selected_page == "Document Analytics":
    render_document_page(archive_file, reference_hash, add_dashboard_notification)

elif selected_page == "Network Log Forensics":
    # Modul jaringan merupakan kontribusi rekan tim dan dipertahankan apa adanya.
    render_network_page(add_dashboard_notification)

elif selected_page == "Audit & Keamanan":
    render_audit_page()

elif selected_page == "Settings" and current_user["role"] == "security_admin":
    st.markdown("### Settings")
    st.write("Pengaturan tampilan dashboard dan koneksi layanan.")
    st.selectbox("Tema dashboard", ["Earthy AgriTech — Forest Green & Ivory"], index=0, disabled=True)
    st.caption(
        "Kredensial Supabase dibaca dari Streamlit Secrets atau environment variable. "
        "Jangan menaruh secrets di GitHub."
    )
    st.info("Untuk mengubah kredensial deployment, buka Settings → Secrets pada Streamlit Community Cloud.")

    from views.user_management_page import render_user_management
    render_user_management()
    st.divider()

    from views.backup_page import render_backup
    render_backup()

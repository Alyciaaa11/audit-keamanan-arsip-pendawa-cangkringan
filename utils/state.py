"""Inisialisasi state sesi Streamlit."""
def initialize_session_state(st):
    defaults = {
        "dashboard_files": {},
        "dashboard_verified_files": set(),
        "dashboard_production": None,
        "dashboard_production_anomalies": 0,
        "dashboard_network_anomalies": None,
        "dashboard_network_source": None,
        "dashboard_notifications": [],
        "saved_archive_name": None,
        "saved_archive_bytes": None,
        "trusted_reference_hash": "",
        "show_notifications": False,
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value.copy() if isinstance(value, (dict, set, list)) else value


def persist_archive_upload(st):
    uploaded = st.session_state.get("archive_upload_widget")
    st.session_state["trusted_reference_hash"] = ""
    st.session_state.pop("trusted_reference_hash_input", None)
    if uploaded is not None:
        st.session_state["saved_archive_name"] = uploaded.name
        st.session_state["saved_archive_bytes"] = uploaded.getvalue()


def persist_reference_hash(st):
    st.session_state["trusted_reference_hash"] = st.session_state.get(
        "trusted_reference_hash_input", ""
    )


def persist_reference_hash(st):
    st.session_state["trusted_reference_hash"] = st.session_state.get(
        "trusted_reference_hash_input", ""
    )

"""Utilitas notifikasi dashboard."""
from datetime import datetime


def add_dashboard_notification(st, message, category="info"):
    notifications = st.session_state.setdefault("dashboard_notifications", [])
    event = {
        "message": message,
        "category": category,
        "time": datetime.now().astimezone().strftime("%H:%M:%S"),
    }
    if not notifications or notifications[-1].get("message") != message:
        notifications.append(event)
    st.session_state["dashboard_notifications"] = notifications[-20:]

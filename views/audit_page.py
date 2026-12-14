import pandas as pd
import streamlit as st
from database.persistence import rows

def render_audit_page():
    st.header('Audit & Keamanan')
    try: events=rows('audit_logs')
    except Exception: st.error('Riwayat database tidak dapat dibaca.'); return
    if not events: st.info('Belum ada aktivitas tercatat.'); return
    df=pd.DataFrame(events); df['created_at']=pd.to_datetime(df['created_at'],utc=True).dt.tz_convert('Asia/Jakarta').dt.strftime('%d-%m-%Y %H:%M WIB')
    shared=['created_at','actor_name','actor_role','action','status']
    st.subheader('Riwayat aktivitas bersama')
    st.dataframe(df[shared],hide_index=True)
    from database.persistence import context, admin
    if admin(context()[1]):
        with st.expander('Detail audit Administrator'): st.dataframe(df[shared+['message']],hide_index=True)
    # Neutralize spreadsheet formula injection in exported text.
    safe=df[shared].copy()
    for col in safe: safe[col]=safe[col].map(lambda x: "'"+x if isinstance(x,str) and x.lstrip().startswith(('=','+','-','@')) else x)
    st.download_button('Unduh audit CSV',safe.to_csv(index=False).encode('utf-8-sig'),'audit.csv','text/csv')

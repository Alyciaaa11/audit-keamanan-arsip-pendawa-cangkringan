"""Descriptive analytics; inventory snapshots and audit events are distinct."""
import pandas as pd


def summarize(records, events, start=None, end=None):
    docs = pd.DataFrame(records, columns=['id','name','format','category','sensitivity','integrity_status','created_at','size'])
    logs = pd.DataFrame(events, columns=['document_id','actor_role','action','status','created_at'])
    # Only events linked to accessible documents; never expose restricted metadata.
    logs = logs[logs.document_id.isin(docs.id)].copy()
    logs['day'] = pd.to_datetime(logs.created_at, utc=True, errors='coerce').dt.tz_convert('Asia/Jakarta').dt.date
    logs = logs[logs.day.notna()]
    if start is not None: logs = logs[logs.day >= start]
    if end is not None: logs = logs[logs.day <= end]
    checks = logs[logs.action == 'verification']
    trend = checks.groupby(['day','status']).size().unstack(fill_value=0).sort_index()
    activity = logs.groupby(['day','actor_role']).size().unstack(fill_value=0).sort_index().rename(columns={'security_admin':'Admin','security_analyst':'Staff'})
    risks = []
    for r in docs.to_dict('records'):
        if r['integrity_status'] == 'Hash berbeda': risks.append((r['name'],'Tinggi','Pemeriksaan terakhir menunjukkan hash berbeda'))
        elif r['integrity_status'] != 'Terverifikasi': risks.append((r['name'],'Sedang','Belum ada pemeriksaan cocok yang tercatat sebagai status terakhir'))
        if r['sensitivity'] == 'Belum diklasifikasi': risks.append((r['name'],'Sedang','Sensitivitas belum diklasifikasikan'))
    return docs, logs, checks, trend, activity, pd.DataFrame(risks, columns=['Dokumen','Perhatian','Alasan'])

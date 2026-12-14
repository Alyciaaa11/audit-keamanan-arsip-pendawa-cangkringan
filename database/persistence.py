"""Server-side persistence. Shared operational audit; restricted document access."""
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from database.supabase_client import get_cloud_client
from database.archive_repository import find_cloud_record
from modules.archive.identifiers import filename_key


def context():
    import streamlit as st
    u = st.session_state.get('current_user') or {}
    if not st.session_state.get('authenticated') or u.get('role') not in ('security_admin','security_analyst') or not u.get('user_id'):
        raise PermissionError('Login diperlukan.')
    c = get_cloud_client()
    if c is None: raise RuntimeError('Database tidak tersedia.')
    return c,u


def admin(u):
    return u['role'] == 'security_admin'


def rows(table, columns='*', order='created_at'):
    c,u=context(); out=[]; offset=0
    while True:
        q=c.table(table).select(columns)
        if not admin(u):
            if table=='document_registry': q=q.in_('sensitivity',['Publik','Internal'])
            elif table!='audit_logs': q=q.eq('actor_id',str(u['user_id']))
        batch=q.order(order,desc=True).order('id').range(offset,offset+499).execute().data or []
        out.extend(batch)
        if len(batch)<500:
            if table=='audit_logs':
                for e in out:
                    e['actor_name']=(e.get('details') or {}).get('actor_name',e['actor_id'])
                    if not admin(u):
                        e['message']='Aktivitas '+e['action']
                        e['details']={}
            return out
        offset+=500


def audit(action,status,message,document_id=None,details=None):
    c,u=context()
    c.table('audit_logs').insert(dict(actor_id=str(u['user_id']),actor_role=u['role'],action=action,status=status,message=message,document_id=document_id,details={**(details or {}),'actor_name':u.get('display_name',u['user_id'])})).execute()


def lookup(digest):
    c,u=context(); q=c.table('document_registry').select('*').eq('sha256',digest)
    if not admin(u): q=q.in_('sensitivity',['Publik','Internal'])
    data=q.limit(1).execute().data
    return data[0] if data else None


def save_document(name, data, fmt, category, sensitivity):
    c,u=context()
    if not admin(u) and sensitivity not in ('Publik','Internal'): raise PermissionError('Label ini memerlukan Admin.')
    from modules.archive.validation import validate_document
    from modules.archive.malware import scan_document
    verdict = scan_document(data)
    if verdict != 'clean':
        audit('malware_scan', verdict, 'Penyimpanan ditahan', details={'sha256': hashlib.sha256(data).hexdigest()})
        raise ValueError('Pemindaian malware tidak lolos.')
    v=validate_document(name,data)
    if not v['valid']: raise ValueError('Dokumen tidak valid.')
    digest=hashlib.sha256(data).hexdigest(); old=lookup(digest)
    if old:
        # Archive registration is idempotent; verification must not change metadata.
        return old
    if c.table('document_registry').select('id').eq('sha256',digest).limit(1).execute().data: raise PermissionError('Registrasi tidak tersedia.')
    baseline=find_cloud_record(c,name)
    if not baseline or baseline['sha256']!=digest: raise ValueError('Hash awal berbeda; registrasi ditolak.')
    path=digest
    bucket=c.storage.from_('secure-documents')
    try: bucket.upload(path,data,{'content-type':'application/octet-stream','upsert':'false'})
    except Exception:
        # Recover only an identical existing object, e.g. after interrupted registration.
        if hashlib.sha256(bucket.download(path)).hexdigest()!=digest: raise ValueError('Objek penyimpanan berbeda.')
    c.table('document_registry').insert(dict(sha256=digest,file_name=Path(name).name,file_name_key=filename_key(name),file_size=len(data),format=v['format'],category=category,sensitivity=sensitivity,storage_path=path,registered_by=str(u['user_id']))).execute()
    record=c.table('document_registry').select('*').eq('sha256',digest).limit(1).execute().data[0]; audit('registration','success','Dokumen terdaftar',record['id']); return record


def download_document(digest):
    c,u=context(); r=lookup(digest)
    if not r: raise PermissionError('Dokumen tidak tersedia.')
    data=c.storage.from_('secure-documents').download(r['storage_path'])
    if hashlib.sha256(data).hexdigest()!=r['sha256']:
        audit('download','Hash berbeda','Integritas objek berbeda',r['id']); raise ValueError('Integritas objek berbeda.')
    from modules.archive.malware import scan_document
    verdict=scan_document(data)
    if verdict!='clean':
        audit('malware_scan',verdict,'Unduhan ditahan',r['id']); raise ValueError('Unduhan tidak lolos pemindaian.')
    audit('download_prepare','success','File disiapkan untuk unduh',r['id']); return data


def inventory():
    records=rows('document_registry'); events=rows('audit_logs'); latest={}
    for e in events:
        if e['action']=='verification' and e['status']!='Isi identik / nama berbeda' and e['document_id'] and e['document_id'] not in latest: latest[e['document_id']]=e['status']
    return [dict(r,name=r['file_name'],size=r['file_size'],integrity_status=latest.get(r['id'],'Belum terverifikasi')) for r in records]


def project_summary():
    c,u=context()
    records=[]; offset=0
    while True:
        batch=c.table('document_registry').select('id,format').order('id').range(offset,offset+499).execute().data or []
        records.extend(batch)
        if len(batch)<500: break
        offset+=500
    latest={}
    for e in rows('audit_logs'):
        if e['action']=='verification' and e['status']!='Isi identik / nama berbeda' and e['document_id'] not in latest: latest[e['document_id']]=e['status']
    return len(records),sum(latest.get(r['id'])=='Terverifikasi' for r in records),len({r['format'] for r in records})

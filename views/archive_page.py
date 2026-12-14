import streamlit as st
from modules.archive.validation import SUPPORTED, MAX_BYTES, validate_document
from modules.archive.service import StoredUpload, calculate_sha256, register_initial_hash, filename_key
from modules.archive.malware import scan_document
from database.archive_repository import find_cloud_record, find_hash_record, classify_reference
from database.persistence import context, lookup, save_document, audit, admin, rows


def render_archive_page(add_dashboard_notification,current_user):
    st.header('Digital Archive & Integrity Verification')
    up=st.file_uploader('Pilih dokumen digital',type=SUPPORTED,key='archive_upload_widget')
    if up is None: return None,''
    data=up.getvalue()
    st.session_state['saved_archive_bytes']=None
    st.session_state['trusted_reference_hash']=''
    if not data or len(data)>MAX_BYTES:
        st.error('File kosong atau melebihi 50 MiB.'); return None,''
    digest=calculate_sha256(data)
    try:
        c,u=context()
        with st.spinner('Menyiapkan antivirus dan memindai dokumen. Inisialisasi pertama dapat memerlukan beberapa menit...'):
            verdict=scan_document(data)
        if verdict!='clean':
            st.error('Ancaman terdeteksi. File ditolak.' if verdict=='detected' else 'Antivirus belum tersedia. Registrasi ditahan.')
            if not st.session_state.get('blocked_'+digest+'_'+verdict):
                audit('malware_scan',verdict,'Pemindaian tidak lolos',details={'sha256':digest})
                st.session_state['blocked_'+digest+'_'+verdict]=True
                st.success('Kejadian tercatat.')
            return None,''
        st.success('Tidak ada malware terdeteksi; bukan jaminan bebas malware.')
        v=validate_document(up.name,data)
        if not v['valid']:
            st.error(v['detail']); return None,''
        st.success(v['detail']); st.code(digest)
        if v['format'] in ('xls','xlsm'): st.warning('Format ini dapat mengandung macro. Jangan aktifkan macro yang tidak dipercaya.')
        by_name=find_cloud_record(c,up.name); by_hash=find_hash_record(c,digest)
        status,baseline=classify_reference(up.name,digest,by_name,by_hash)
        # Check the uploaded digest independently of the selected reference.
        existing=lookup(digest)
        if not existing and c.table('document_registry').select('id').eq('sha256',digest).limit(1).execute().data:
            st.error('Registrasi atau pemeriksaan tidak tersedia untuk akun ini.'); return None,''
        if existing and status=='Baru':
            st.error('Dokumen sudah tersimpan, tetapi referensi hash tidak tersedia. Hubungi pengelola.'); return None,''
        options=rows('document_registry')
        selected=st.selectbox('Referensi arsip (opsional)',[None]+options,format_func=lambda r:r['file_name']+' · '+r['sha256'][:12] if r else 'Deteksi otomatis')
        if selected and status != 'Hash berbeda':
            baseline=find_cloud_record(c,selected['file_name'])
            if not baseline or baseline['sha256']!=selected['sha256']: raise ValueError('Referensi tidak konsisten.')
            status,_=classify_reference(up.name,digest,baseline if baseline['file_name_key']==filename_key(up.name) else None,baseline if baseline['sha256']==digest else None)
            if baseline['sha256']!=digest: status='Hash berbeda'
        r=lookup(baseline['sha256']) if baseline else None
        if baseline and not r and c.table('document_registry').select('id').eq('sha256',baseline['sha256']).limit(1).execute().data:
            st.error('Registrasi atau pemeriksaan tidak tersedia untuk akun ini.'); return None,''
        if status=='Baru':
            confirmed=st.checkbox('Saya memastikan dokumen ini layak menjadi referensi awal.',key='confirm_'+digest)
            if st.button('Simpan hash awal ke cloud',disabled=not confirmed):
                outcome,_=register_initial_hash(c,up.name,digest,len(data),u,data=data)
                audit('baseline',outcome,'Registrasi hash awal'); st.rerun()
            return None,''
        if status=='Hash berbeda': st.error('Indikasi perubahan isi. Referensi asli tidak diubah.')
        elif status=='Isi identik / nama berbeda': st.warning('Isi identik dengan referensi; nama berbeda. Tidak perlu registrasi ulang.')
        else: st.info('Hash cocok dengan referensi tersimpan.')
        if st.session_state.pop('archive_saved_notice',None)==digest: st.success('Dokumen tersimpan.')
        if r: st.caption('Referensi: '+r['file_name'])
        if status=='Terverifikasi' and r:
            left,right=st.columns(2)
            left.caption('Kategori tersimpan')
            left.write(r['category'])
            right.caption('Sensitivitas tersimpan')
            right.write(r['sensitivity'])
        if status=='Terverifikasi' and not r and not existing:
            st.info('Hash awal terdaftar, tetapi dokumen belum tersimpan dalam inventaris. Lengkapi klasifikasi satu kali.')
            cats=['Lainnya','Surat resmi','Keuangan','Kerja sama','Laporan','Dokumentasi','Undangan']
            sens=['Belum diklasifikasi','Publik','Internal','Rahasia'] if admin(u) else ['Publik','Internal']
            category=st.selectbox('Kategori',cats,index=cats.index(r['category']) if r and r['category'] in cats else 0)
            sensitivity=st.selectbox('Sensitivitas',sens,index=sens.index(r['sensitivity']) if r and r['sensitivity'] in sens else 0,disabled=bool(r and not admin(u)))
            if st.button('Simpan dokumen dan kategori'):
                r=save_document(up.name,data,v['format'],category,sensitivity); st.session_state['archive_saved_notice']=digest; st.rerun()
        if st.button('Periksa hash dan catat hasil'):
            audit('verification',status,'Pemeriksaan integritas',r['id'] if r else None,{'sha256':digest,'reference_sha256':baseline['sha256'],'uploaded_name':up.name})
            st.success('Hasil pemeriksaan tercatat: '+status)
        if status=='Terverifikasi' and r:
            st.session_state['saved_archive_name']=up.name; st.session_state['saved_archive_bytes']=data
            st.session_state['trusted_reference_hash']=baseline['sha256']
            return StoredUpload(up.name,data),baseline['sha256']
        return None,''
    except Exception:
        st.error('Operasi keamanan gagal. Registrasi ditahan.'); return None,''

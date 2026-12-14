import streamlit as st
from modules.archive.backup import export_admin, verify

def render_backup():
    u=st.session_state.get('current_user') or {}
    if not st.session_state.get('authenticated') or u.get('role')!='security_admin':
        return
    st.markdown('### Backup & Recovery')
    st.caption('Backup manual terenkripsi AES-256-GCM. Hentikan perubahan data selama ekspor. Simpan di luar Supabase dan simpan passphrase terpisah. Maksimum isi 64 MiB.')
    st.warning('Verifikasi pemulihan tidak menulis ke database. Backup dapat berisi dokumen berbahaya; jangan membuka dokumen tanpa pemindaian.')
    with st.form('backup_create',clear_on_submit=True):
        password=st.text_input('Passphrase backup (minimal 16 karakter)',type='password')
        confirm=st.text_input('Ulangi passphrase',type='password')
        submit=st.form_submit_button('Buat backup terenkripsi')
    if submit:
        st.session_state.pop('encrypted_backup',None)
        if password!=confirm or len(password)<16:
            st.error('Passphrase tidak cocok atau terlalu pendek.')
        else:
            try:
                with st.spinner('Menyiapkan backup...'):
                    st.session_state['encrypted_backup']=export_admin(password)
            except Exception:
                st.error('Backup gagal. Periksa koneksi, integritas dokumen dan batas ukuran.')
    if st.session_state.get('encrypted_backup'):
        st.download_button('Unduh backup',st.session_state['encrypted_backup'],'agribusiness.asab',mime='application/octet-stream')
        if st.button('Hapus backup dari sesi'):
            st.session_state.pop('encrypted_backup',None)
            st.rerun()
    with st.form('backup_verify',clear_on_submit=True):
        uploaded=st.file_uploader('Arsip backup',type=['asab'])
        secret=st.text_input('Passphrase verifikasi',type='password')
        check=st.form_submit_button('Verifikasi pemulihan')
    if check and uploaded is not None:
        try:
            result=verify(uploaded.getvalue(),secret)
            st.success('Dekripsi dan integritas dokumen berhasil. Tidak ada perubahan database.')
            st.json(result)
        except Exception:
            st.error('Verifikasi gagal: passphrase salah, arsip rusak atau format tidak valid.')

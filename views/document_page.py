import pandas as pd
import streamlit as st
from html import escape
from utils.ui_icons import icon_html
from database.persistence import inventory, download_document, rows
from modules.analytics.document_security import summarize
from datetime import datetime
from zoneinfo import ZoneInfo
from views.production_page import render_production_page


def render_document_page(archive_file,reference_hash,notify):
    st.header('Document Analytics & Library')
    try: records=inventory()
    except Exception: st.error('Inventaris database tidak dapat dibaca.'); return
    st.subheader('Document Security Analytics')
    st.caption('Inventaris saat ini sesuai hak akses. Filter periode hanya berlaku untuk riwayat aktivitas dokumen (WIB).')
    try:
        events = rows('audit_logs')
        today = datetime.now(ZoneInfo('Asia/Jakarta')).date()
        dates = pd.to_datetime([e.get('created_at') for e in events if e.get('document_id') in {r['id'] for r in records}], utc=True, errors='coerce').tz_convert('Asia/Jakarta')
        first = min([today]+[d.date() for d in dates if not pd.isna(d)])
        period = st.date_input('Periode riwayat', value=(first,today), key='doc_security_period')
        if len(period) != 2:
            st.info('Pilih tanggal awal dan akhir.'); period=(first,today)
        df, logs, checks, trend, activity, risks = summarize(records,events,*period)
        cols=st.columns(4)
        for col,label,count in zip(cols,['Dokumen unik','Terverifikasi','Belum terverifikasi / lainnya','Hash berbeda'],[len(df),int((df.integrity_status=='Terverifikasi').sum()),int((~df.integrity_status.isin(['Terverifikasi','Hash berbeda'])).sum()),int((df.integrity_status=='Hash berbeda').sum())]): col.metric(label,count)
        st.caption('Status berdasarkan pemeriksaan terakhir yang tercatat, bukan pemindaian ulang file.')
        if not df.empty:
            for col,field,label in zip(st.columns(3),['category','format','sensitivity'],['Kategori','Format','Sensitivitas']):
                with col:
                    st.write(label); st.bar_chart(df[field].value_counts(),height=220,color="#567D46")
        st.metric('Kejadian isi identik / nama berbeda', int((checks.status=='Isi identik / nama berbeda').sum()))
        st.write('Tren pemeriksaan integritas')
        st.caption(f'{len(checks)} pemeriksaan terkait dokumen yang dapat diakses dalam periode pilihan.')
        if trend.empty: st.info('Belum ada pemeriksaan dalam periode ini.')
        else:
            import altair as alt
            chart=trend.reset_index().melt(id_vars='day',var_name='Status',value_name='Jumlah')
            chart['day']=chart['day'].astype(str)
            base=alt.Chart(chart).encode(x=alt.X('day:O',title='Tanggal WIB'),y=alt.Y('Jumlah:Q'),color=alt.Color('Status:N',scale=alt.Scale(scheme='dark2')),tooltip=['day','Status','Jumlah'])
            st.altair_chart(base.mark_bar() if len(trend)==1 else base.mark_line(point=True),use_container_width=True)
        st.write('Aktivitas dokumen Admin dan Staff')
        if activity.empty: st.info('Belum ada aktivitas dokumen dalam periode ini.')
        else:
            activity=activity.copy(); activity.index=activity.index.astype(str)
            st.bar_chart(activity)
        st.subheader('Dokumen yang membutuhkan perhatian')
        if risks.empty: st.info('Tidak ada indikator perhatian pada inventaris yang terlihat. Ini bukan jaminan keamanan.')
        else: st.dataframe(risks,hide_index=True)
        st.caption('Hash berbeda berarti kandidat yang diperiksa tidak cocok dengan referensi. Ini bukan bukti bahwa file asli di storage berubah. Belum terverifikasi juga bukan bukti kebocoran.')
        summary=pd.DataFrame([{'Indikator':'Dokumen unik','Jumlah':len(df)}, {'Indikator':'Pemeriksaan periode','Jumlah':len(checks)}]+[{'Indikator':'Status: '+str(k),'Jumlah':v} for k,v in df.integrity_status.value_counts().items()])
        st.download_button('Ekspor ringkasan CSV',summary.to_csv(index=False).encode('utf-8-sig'),'ringkasan_keamanan.csv','text/csv')
    except Exception:
        st.error('Analitik riwayat tidak dapat dimuat. Inventaris tetap tersedia.')
    if records:
        df=pd.DataFrame(records)
        st.subheader('Document Library')
        categories=['Semua']+sorted(set(df.category.unique().tolist()) | {'Lainnya'})
        cols=st.columns(3)
        for i,c in enumerate(categories):
            if cols[i%3].button('📁 '+c+' ('+str(len(df) if c=='Semua' else int((df.category==c).sum()))+')',key='folder_'+c): st.session_state['library_category']=c
        cat=st.session_state.get('library_category','Semua')
        if cat not in categories: cat='Semua'
        st.caption('Kategori: '+cat)
        search=st.text_input('Cari dokumen')
        filtered=df[df.name.str.contains(search,case=False,regex=False)]
        if cat!='Semua': filtered=filtered[filtered.category==cat]
        if filtered.empty: st.info('Tidak ada dokumen yang dapat diakses pada kategori atau pencarian ini.')
        with st.container(height=400):
            for _,r in filtered.iterrows():
                left,right=st.columns([5,1])
                left.markdown(f'{icon_html("document_icon", 24)} {escape(str(r["name"]))}', unsafe_allow_html=True)
                left.caption(r['category']+' · '+r['sensitivity']+' · '+r['integrity_status'])
                # Fetch only on explicit request; avoid downloading all files on page load.
                if right.button('Siapkan unduh',key='prepare_'+r['sha256']):
                    try:
                        data=download_document(r['sha256'])
                        right.download_button('Unduh',data,file_name=r['name'],mime='application/octet-stream',key='download_'+r['sha256'])
                    except Exception: right.error('Unduhan gagal.')
                st.divider()
    else:
        st.subheader('Document Library')
        st.caption('Lainnya (0)')
        st.info('Belum ada dokumen yang dapat diakses.')
    if st.checkbox('Buka analitik produksi opsional',key='optional_production'): render_production_page(archive_file,reference_hash,notify)

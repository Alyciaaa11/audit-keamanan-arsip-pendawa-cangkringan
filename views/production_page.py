from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

from modules.archive.service import (
    calculate_sha256,
    get_cloud_client,
    validate_file_against_cloud
)

from modules.production.preprocessing import (
    load_production_file,
    clean_production_frame
)

from modules.production.anomaly_detection import detect_production_changes


def render_production_page(archive_file, reference_hash, add_dashboard_notification):
    st.header("Production Analytics & Anomaly Detection")
    st.write(
        "Tab ini memakai file yang sama dengan Tab 1. Upload cukup sekali, lalu "
        "hasil verifikasi integritas menjadi gerbang sebelum analisis produksi."
    )

    from modules.archive.validation import validate_document
    if archive_file is not None:
        check = validate_document(archive_file.name, archive_file.getvalue())
        if not check['valid']:
            st.error(check['detail']); return
        if check['format'] not in ('csv','xlsx','xlsm','xls'):
            st.info('Analitik produksi opsional hanya untuk tabel produksi. Dokumen ini tetap dapat diperiksa integritasnya.'); return
    production_file = archive_file
    use_default = False
    df = None

    if production_file is not None:
        file_bytes = production_file.getvalue()
        production_hash = calculate_sha256(file_bytes)
        integrity_allowed = True
        verification_status = "unverified"
        cloud_client = None
        cloud_error = None

        if reference_hash.strip():
            if production_hash.lower() == reference_hash.strip().lower():
                verification_status = "match_manual"
                st.success("Verifikasi Tab 1: SHA-256 cocok dengan referensi yang dimasukkan.")
            else:
                verification_status = "mismatch_manual"
                integrity_allowed = False
                st.error("ANALISIS DIBLOKIR: SHA-256 file tidak cocok dengan referensi di Tab 1.")

        try:
            cloud_client = get_cloud_client()
        except Exception as exc:
            cloud_error = str(exc)

        if integrity_allowed:
            if cloud_client is None:
                if cloud_error and verification_status == "match_manual":
                    st.warning(
                        f"Registry cloud tidak dapat dihubungi ({cloud_error}). "
                        "Hash referensi manual cocok; analisis dilanjutkan berdasarkan referensi tersebut."
                    )
                elif cloud_error:
                    st.error(f"Validasi registry cloud gagal: {cloud_error}")
                    integrity_allowed = False
                elif verification_status != "match_manual":
                    st.warning(
                        "Status file BELUM TERVERIFIKASI: registry cloud belum tersedia dan "
                        "hash referensi tepercaya belum cocok/dimasukkan. Demi keamanan, "
                        "analisis normal tidak dibuka otomatis."
                    )
                    allow_unverified = st.checkbox(
                        "Saya memahami file belum terverifikasi dan ingin menjalankan analisis terbatas (mode demo)",
                        value=False,
                        key="allow_unverified_production"
                    )
                    integrity_allowed = allow_unverified
                    if allow_unverified:
                        verification_status = "unverified_demo"
                        st.warning("Mode demo aktif: hasil analisis bukan berarti file telah dinyatakan aman.")
            else:
                try:
                    _, cloud_status, record = validate_file_against_cloud(
                        cloud_client, production_file.name, production_hash
                    )
                    if cloud_status == "match":
                        verification_status = "match_cloud"
                        st.success("Verifikasi integritas berhasil: hash cocok dengan hash tepercaya di cloud.")
                    elif cloud_status == "mismatch":
                        verification_status = "mismatch_cloud"
                        integrity_allowed = False
                        st.error(
                            "ANALISIS DIBLOKIR: nama file ini terdaftar di cloud, tetapi isi file "
                            "berbeda dari hash tepercaya. Periksa versi file atau minta otorisasi pemilik data."
                        )
                        st.caption(f"Hash tepercaya: {record['sha256']}")
                        st.caption(f"Hash file saat ini: {production_hash}")
                    elif verification_status == "match_manual":
                        st.info("Referensi manual cocok; file dapat dianalisis meskipun belum terdaftar di cloud.")
                    else:
                        st.warning(
                            "File belum memiliki hash tepercaya di cloud. Simpan hash awal melalui Tab 1 "
                            "setelah memastikan file ini memang merupakan versi resmi."
                        )
                        allow_unverified = st.checkbox(
                            "Lanjutkan analisis terbatas untuk file yang belum terdaftar (mode demo)",
                            value=False,
                            key="allow_unregistered_production"
                        )
                        integrity_allowed = allow_unverified
                        if allow_unverified:
                            verification_status = "unverified_demo"
                            st.warning("Mode demo aktif: file belum terverifikasi oleh registry.")
                except Exception as exc:
                    st.error(f"Validasi registry cloud gagal; analisis dihentikan demi keamanan: {exc}")
                    integrity_allowed = False

        if integrity_allowed:
            try:
                df, source_sheet = load_production_file(production_file)
                st.success(f"File yang sama dari Tab 1 berhasil dibaca. Sumber data: {source_sheet}")
                st.caption(f"SHA-256 sumber analisis: {production_hash}")
                if verification_status.startswith("match"):
                    st.caption("Status integritas: terverifikasi cocok.")
                else:
                    st.caption("Status integritas: BELUM TERVERIFIKASI — gunakan hasil dengan kehati-hatian.")
            except Exception as exc:
                st.error(f"File belum berhasil diproses: {exc}")
                st.info(
                    "Format yang didukung: tabel long (produk, satuan, tahun, produksi), "
                    "format wide dengan kolom tahun, atau workbook dengan header bertingkat."
                )
    else:
        st.info("Upload file di Tab 1 terlebih dahulu. Tab 2 akan menggunakan file yang sama tanpa upload ulang.")
        default_path = Path(__file__).resolve().parents[1] / "data_produksi_bersih.csv"
        if default_path.exists():
            use_default = st.checkbox(
                "Gunakan data demo lokal karena belum ada file yang di-upload di Tab 1",
                value=False,
                key="use_default_production_demo"
            )
            if use_default:
                try:
                    df, source_sheet = load_production_file(None, default_path=default_path)
                    st.warning("Data demo lokal digunakan; data ini tidak melalui verifikasi file Tab 1.")
                except Exception as exc:
                    st.warning(f"Data demo belum bisa dibaca: {exc}")

    if df is not None and not df.empty:
        df = clean_production_frame(df)

        if df.empty:
            st.warning("File terbaca, tetapi tidak ada baris produksi valid.")
        else:
            st.success(f"Berhasil menyiapkan {len(df)} catatan produksi.")
            st.caption(f"Tahun terdeteksi: {df['tahun'].min()}–{df['tahun'].max()}")

            st.sidebar.markdown("---")
            st.sidebar.subheader("Filter Produksi")
            min_year, max_year = int(df["tahun"].min()), int(df["tahun"].max())
            if min_year < max_year:
                year_range = st.sidebar.slider(
                    "Rentang tahun",
                    min_value=min_year,
                    max_value=max_year,
                    value=(min_year, max_year),
                    step=1,
                    key="production_year_range"
                )
            else:
                year_range = (min_year, max_year)
                st.sidebar.write("Tahun data:", min_year)

            # Data produksi yang valid untuk ringkasan Dashboard.
            st.session_state["dashboard_production"] = df.copy()

            product_options = sorted(df["produk"].unique().tolist())
            selected_products = st.sidebar.multiselect(
                "Pilih produk",
                options=product_options,
                default=product_options,
                key="production_products"
            )

            filtered = df[
                df["tahun"].between(year_range[0], year_range[1])
                & df["produk"].isin(selected_products)
            ].copy()

            if filtered.empty:
                st.warning("Tidak ada data untuk filter yang dipilih.")
            else:
                c1, c2, c3 = st.columns(3)
                c1.metric("Jumlah produk", filtered["produk"].nunique())
                c2.metric("Jumlah catatan", len(filtered))
                c3.metric("Rentang tahun", f"{filtered['tahun'].min()}–{filtered['tahun'].max()}")

                st.info(
                    "Produksi ditampilkan menurut satuannya. Nilai dengan satuan berbeda "
                    "(misalnya Liter, Kg, dan Zak) tidak dijumlahkan menjadi satu total."
                )

                st.subheader("Tren Produksi per Produk")
                trend = filtered.groupby(
                    ["tahun", "produk", "satuan"], as_index=False
                )["produksi"].sum()
                fig = px.line(
                    trend, x="tahun", y="produksi", color="produk", markers=True,
                    hover_data=["satuan"],
                    labels={
                        "tahun": "Tahun", "produksi": "Jumlah produksi",
                        "produk": "Produk", "satuan": "Satuan"
                    }
                )
                fig.update_layout(
                    template="plotly_white", paper_bgcolor="rgba(255,255,255,0)",
                    plot_bgcolor="rgba(255,255,255,0.72)", font=dict(family="DM Sans, sans-serif", color="#35533d"),
                    margin=dict(l=15, r=15, t=35, b=15), legend_title_text="Produk",
                )
                fig.update_xaxes(showgrid=False, linecolor="#e5ddef")
                fig.update_yaxes(gridcolor="#e6eee4", zerolinecolor="#e5ddef")
                st.plotly_chart(fig, use_container_width=True)

                st.subheader("Perbandingan Produksi")
                available_years = sorted(filtered["tahun"].unique().tolist(), reverse=True)
                comparison_year = st.selectbox(
                    "Pilih tahun",
                    available_years,
                    key="production_comparison_year"
                )
                comparison = filtered[filtered["tahun"] == comparison_year]
                bar = px.bar(
                    comparison, x="produk", y="produksi", color="satuan",
                    labels={
                        "produk": "Produk", "produksi": "Jumlah produksi",
                        "satuan": "Satuan"
                    },
                    title=f"Produksi Tahun {comparison_year}"
                )
                bar.update_layout(
                    template="plotly_white", paper_bgcolor="rgba(255,255,255,0)",
                    plot_bgcolor="rgba(255,255,255,0.72)", font=dict(family="DM Sans, sans-serif", color="#35533d"),
                    margin=dict(l=15, r=15, t=45, b=15), showlegend=False,
                )
                bar.update_xaxes(showgrid=False, linecolor="#e5ddef")
                bar.update_yaxes(gridcolor="#e6eee4", zerolinecolor="#e5ddef")
                st.plotly_chart(bar, use_container_width=True)

                st.subheader("Pemeriksaan Perubahan Produksi")
                threshold = st.slider(
                    "Tandai perubahan tahunan di atas (%)",
                    min_value=10, max_value=200, value=50, step=10,
                    key="production_change_threshold"
                )
                yearly, alerts = detect_production_changes(filtered, threshold)
                if alerts.empty:
                    st.success("Tidak ada nilai yang melewati aturan trigger pada data terpilih.")
                else:
                    st.warning(f"Ditemukan {len(alerts)} catatan yang perlu ditinjau.")
                    st.dataframe(
                        alerts[["produk", "satuan", "tahun", "produksi_sebelumnya", "produksi", "perubahan_persen", "alasan_tinjau"]],
                        use_container_width=True,
                        hide_index=True
                    )

                st.session_state["dashboard_production_anomalies"] = len(alerts)
                if len(alerts) > 0:
                    add_dashboard_notification(
                        f"Ditemukan {len(alerts)} catatan perubahan produksi yang perlu ditinjau.",
                        "warning"
                    )
                else:
                    add_dashboard_notification(
                        "Analisis perubahan produksi selesai: tidak ada trigger pada data terpilih.",
                        "success"
                    )

                st.caption(
                    f"Metode: aturan perubahan tahunan. Trigger aktif jika perubahan absolut melebihi {threshold}% "
                    "atau produksi berubah dari 0 menjadi nilai nonzero. Ini hanya penanda untuk pemeriksaan admin, "
                    "bukan bukti otomatis adanya kesalahan, manipulasi, atau kecurangan."
                )

                with st.expander("Lihat data produksi yang sudah distandardisasi"):
                    st.dataframe(
                        filtered.sort_values(["tahun", "produk"]),
                        use_container_width=True,
                        hide_index=True
                    )

                csv_data = filtered.to_csv(index=False).encode("utf-8-sig")
                st.download_button(
                    "Unduh data hasil standardisasi (CSV)",
                    data=csv_data,
                    file_name="data_produksi_standard.csv",
                    mime="text/csv"
                )
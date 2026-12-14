"""Aturan deteksi perubahan produksi tahunan untuk peninjauan admin."""
from __future__ import annotations

import pandas as pd


def detect_production_changes(data: pd.DataFrame, threshold: float = 50.0):
    """Kembalikan tabel tahunan dan baris yang melewati aturan trigger.

    Data dikelompokkan per produk dan satuan agar unit yang berbeda tidak
    dibandingkan atau dijumlahkan bersama.
    """
    required = {"produk", "satuan", "tahun", "produksi"}
    missing = required.difference(data.columns)
    if missing:
        raise ValueError(f"Kolom wajib belum tersedia: {', '.join(sorted(missing))}")
    if threshold < 0:
        raise ValueError("Ambang perubahan tidak boleh negatif.")

    yearly = (
        data.groupby(["produk", "satuan", "tahun"], as_index=False)["produksi"]
        .sum()
        .sort_values(["produk", "satuan", "tahun"])
    )
    yearly["produksi_sebelumnya"] = yearly.groupby(
        ["produk", "satuan"]
    )["produksi"].shift(1)
    previous = yearly["produksi_sebelumnya"]
    yearly["perubahan_persen"] = (
        (yearly["produksi"] - previous)
        / previous.where(previous != 0)
        * 100
    )

    def explain(row):
        before = row["produksi_sebelumnya"]
        current = row["produksi"]
        change = row["perubahan_persen"]
        if pd.isna(before):
            return "Belum ada data tahun sebelumnya untuk pembanding."
        if before == 0 and current != 0:
            return "Produksi berubah dari 0 menjadi nilai nonzero; persentase perubahan tidak dapat dihitung."
        if pd.isna(change):
            return "Perubahan persentase tidak dapat dihitung dari data yang tersedia."
        if abs(change) > threshold:
            direction = "naik" if change > 0 else "turun"
            return f"Produksi {direction} {abs(change):.1f}% dibanding tahun sebelumnya (ambang {threshold}%)."
        return "Tidak melewati ambang perubahan yang ditetapkan."

    yearly["alasan_tinjau"] = yearly.apply(explain, axis=1)
    yearly["perlu_ditinjau"] = (
        (yearly["perubahan_persen"].abs() > threshold)
        | ((previous == 0) & (yearly["produksi"] != 0))
    )
    alerts = yearly[yearly["perlu_ditinjau"]].copy()
    return yearly, alerts

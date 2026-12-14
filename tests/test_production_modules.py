import hashlib
import pandas as pd
import pytest

from modules.archive.hashing import calculate_sha256
from modules.production.preprocessing import (
    parse_year,
    parse_wide_excel_sheet,
    standardise_long_table,
    load_production_file,
    clean_production_frame,
)
from modules.production.anomaly_detection import detect_production_changes


def test_sha256_matches_standard_library():
    content = b"agribusiness archive"
    assert calculate_sha256(content) == hashlib.sha256(content).hexdigest()


def test_sha256_rejects_non_bytes():
    with pytest.raises(TypeError):
        calculate_sha256("not bytes")


def test_parse_year_supports_dynamic_historical_years():
    assert parse_year("2010") == 2010
    assert parse_year(2000.0) == 2000
    assert parse_year("not a year") is None


def test_standardise_long_table_aliases_and_units():
    raw = pd.DataFrame({
        "Nama Produk": ["Pupuk A", "Pupuk B"],
        "Unit": ["Liter", "Kg"],
        "Year": [2010, 2011],
        "Jumlah Produksi": ["100", "250"],
    })
    result = standardise_long_table(raw)
    assert list(result.columns) == ["produk", "satuan", "tahun", "produksi"]
    assert result["tahun"].tolist() == [2010, 2011]
    assert result["satuan"].tolist() == ["Liter", "Kg"]


def test_parse_wide_sheet():
    raw = pd.DataFrame([
        ["Rekapitulasi", None, None, None],
        ["Varian Produk", "Keterangan", None, None],
        [None, None, 2000, 2001],
        ["Produk A", "Kg", 10, 15],
        ["Produk B", "Liter", 20, 25],
    ])
    result = parse_wide_excel_sheet(raw)
    assert result is not None
    assert len(result) == 4
    assert set(result["tahun"]) == {2000, 2001}


def test_load_csv_from_bytes():
    content = b"produk;satuan;tahun;produksi\nProduk A;Kg;2010;100\n"
    class Upload:
        name = "sample.csv"
        def getvalue(self):
            return content
    result, source = load_production_file(Upload())
    assert source == "CSV"
    assert result.iloc[0].to_dict() == {
        "produk": "Produk A", "satuan": "Kg", "tahun": 2010, "produksi": 100
    }


def test_anomaly_detection_keeps_units_separate_and_flags_large_change():
    data = pd.DataFrame({
        "produk": ["A", "A", "A"],
        "satuan": ["Kg", "Kg", "Liter"],
        "tahun": [2020, 2021, 2021],
        "produksi": [100, 300, 900],
    })
    yearly, alerts = detect_production_changes(data, threshold=50)
    assert len(yearly) == 3
    assert len(alerts) == 1
    assert alerts.iloc[0]["satuan"] == "Kg"
    assert alerts.iloc[0]["perubahan_persen"] == 200


def test_clean_production_frame_drops_invalid_rows_and_normalises_unit():
    raw = pd.DataFrame({
        "produk": ["Produk A", "Produk B", ""],
        "satuan": ["Kg", None, "Liter"],
        "tahun": ["2010", "2011.5", "2012"],
        "produksi": ["10", "20", "30"],
    })
    result = clean_production_frame(raw)
    assert len(result) == 1
    assert result.iloc[0]["tahun"] == 2010
    assert result.iloc[0]["satuan"] == "Kg"

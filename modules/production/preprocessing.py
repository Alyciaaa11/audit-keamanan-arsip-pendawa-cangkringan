"""Pembacaan dan standardisasi file produksi Excel/CSV."""
from __future__ import annotations

from io import BytesIO
from pathlib import Path

import pandas as pd


def normalise_text(value):
    return " ".join(str(value).strip().lower().replace("_", " ").split())


def parse_year(value):
    try:
        number = float(str(value).strip())
        if number.is_integer() and 1900 <= number <= 2100:
            return int(number)
    except (ValueError, TypeError):
        pass
    return None


def standardise_long_table(df):
    df = df.copy()
    metric = next((c for c in df.columns if normalise_text(c)=="metric"), None)
    if metric is not None:
        df = df[df[metric].astype(str).str.lower().str.strip().isin(["production", "annual_fruit_production", "produksi"])].copy()
    original_columns = list(df.columns)
    normalised = {c: normalise_text(c) for c in original_columns}

    aliases = {
        "produk": {"produk", "product", "varian produk", "nama produk", "commodity", "komoditas"},
        "satuan": {"satuan", "unit", "units", "keterangan"},
        "tahun": {"tahun", "year", "periode tahun"},
        "produksi": {"produksi", "production", "jumlah produksi", "nilai produksi", "hasil produksi"},
    }

    if metric is not None: aliases["produksi"].add("value")
    rename = {}
    for target, candidates in aliases.items():
        for col in original_columns:
            if normalised[col] in candidates:
                rename[col] = target
                break
    df = df.rename(columns=rename)

    if {"produk", "tahun", "produksi"}.issubset(df.columns):
        if "satuan" not in df.columns:
            df["satuan"] = "Tidak diketahui"
        df = df[["produk", "satuan", "tahun", "produksi"]].copy()
        df["produk"] = df["produk"].astype("string").str.strip()
        df["satuan"] = df["satuan"].astype("string").str.strip()
        df["tahun"] = pd.to_numeric(df["tahun"], errors="coerce")
        df["produksi"] = pd.to_numeric(df["produksi"], errors="coerce")
        df = df.dropna(subset=["produk", "tahun", "produksi"])
        df = df[(df["produk"] != "") & (df["tahun"] % 1 == 0)].copy()
        df["tahun"] = df["tahun"].astype(int)
        return df.drop_duplicates()
    return None


def parse_wide_excel_sheet(raw):
    raw = raw.copy()
    raw = raw.dropna(axis=1, how="all")
    if raw.empty:
        return None

    product_header_row = None
    product_col = None
    unit_col = None
    for r in range(min(15, len(raw))):
        vals = [normalise_text(v) if pd.notna(v) else "" for v in raw.iloc[r].tolist()]
        for c, val in enumerate(vals):
            if val in {"varian produk", "produk", "nama produk", "product"}:
                product_header_row, product_col = r, c
            if val in {"keterangan", "satuan", "unit"}:
                unit_col = c
        if product_header_row is not None:
            break

    if product_header_row is None:
        return None

    year_row = None
    year_columns = {}
    for r in range(product_header_row + 1, min(product_header_row + 5, len(raw))):
        found = {}
        for c, val in enumerate(raw.iloc[r].tolist()):
            year = parse_year(val)
            if year is not None:
                found[c] = year
        if len(found) >= 1:
            year_row, year_columns = r, found
            break
    if year_row is None:
        return None

    if unit_col is None:
        for r in range(max(0, product_header_row - 1), min(product_header_row + 2, len(raw))):
            for c, val in enumerate(raw.iloc[r].tolist()):
                if normalise_text(val) in {"keterangan", "satuan", "unit"}:
                    unit_col = c
                    break

    rows = []
    for r in range(year_row + 1, len(raw)):
        product = raw.iat[r, product_col] if product_col < raw.shape[1] else None
        if pd.isna(product) or not str(product).strip():
            if rows: break
            continue
        product_text = str(product).strip()
        if any(t in normalise_text(product_text) for t in ("harga", "area pemasaran", "note", "catatan")): break
        if normalise_text(product_text) in {"varian produk", "produk", "nama produk", "total"}:
            continue
        unit = raw.iat[r, unit_col] if unit_col is not None and unit_col < raw.shape[1] else "Tidak diketahui"
        if pd.isna(unit) or not str(unit).strip():
            unit = "Tidak diketahui"
        for c, year in year_columns.items():
            if c >= raw.shape[1]:
                continue
            value = raw.iat[r, c]
            numeric_value = pd.to_numeric(value, errors="coerce")
            if pd.notna(numeric_value):
                rows.append({
                    "produk": product_text,
                    "satuan": str(unit).strip(),
                    "tahun": year,
                    "produksi": float(numeric_value),
                })

    if not rows:
        return None
    return pd.DataFrame(rows)


def load_production_file(uploaded_file, default_path=None):
    filename = uploaded_file.name.lower() if uploaded_file is not None else str(default_path).lower()

    if uploaded_file is None:
        if default_path is None or not Path(default_path).exists():
            raise ValueError("Tidak ada file yang diunggah dan file default tidak ditemukan.")
        content = Path(default_path).read_bytes()
    else:
        content = uploaded_file.getvalue()

    if filename.endswith(".csv"):
        errors = []
        for sep in [",", ";", "\t"]:
            try:
                df = pd.read_csv(BytesIO(content), sep=sep)
                parsed = standardise_long_table(df)
                if parsed is not None and not parsed.empty:
                    return parsed, "CSV"
            except Exception as exc:
                errors.append(str(exc))
        for header in range(0, 8):
            try:
                df = pd.read_csv(BytesIO(content), header=header)
                parsed = standardise_long_table(df)
                if parsed is not None and not parsed.empty:
                    return parsed, "CSV"
            except Exception:
                pass
        raise ValueError("CSV tidak dikenali sebagai tabel produksi dengan kolom produk/tahun/produksi.")

    if not filename.endswith((".xlsx", ".xlsm", ".xls")):
        raise ValueError("Format file belum didukung. Gunakan XLSX, XLSM, XLS, atau CSV.")

    xls = pd.ExcelFile(BytesIO(content))
    failures = []
    sheet_names = sorted(
        xls.sheet_names,
        key=lambda name: ("catatan" in normalise_text(name) or "note" in normalise_text(name), xls.sheet_names.index(name))
    )

    for sheet in sheet_names:
        for header in range(0, 8):
            try:
                df = pd.read_excel(BytesIO(content), sheet_name=sheet, header=header)
                parsed = standardise_long_table(df)
                if parsed is not None and not parsed.empty:
                    return parsed, sheet
            except Exception as exc:
                failures.append(f"{sheet}: {exc}")

        try:
            raw = pd.read_excel(BytesIO(content), sheet_name=sheet, header=None)
            parsed = parse_wide_excel_sheet(raw)
            if parsed is not None and not parsed.empty:
                return parsed, sheet
        except Exception as exc:
            failures.append(f"{sheet}: {exc}")

    raise ValueError(
        "Belum bisa mengenali tabel produksi di sheet mana pun. "
        "Pastikan workbook berisi kolom produk/komoditas, tahun, dan nilai produksi. "
        "Sheet yang diperiksa: " + ", ".join(xls.sheet_names)
    )


def clean_production_frame(df: pd.DataFrame) -> pd.DataFrame:
    """Validasi dan rapikan tabel produksi ke empat kolom kanonis."""
    required = ["produk", "satuan", "tahun", "produksi"]
    missing = [column for column in required if column not in df.columns]
    if missing:
        raise ValueError(f"Kolom produksi tidak lengkap: {', '.join(missing)}")

    cleaned = df[required].copy()
    cleaned["tahun"] = pd.to_numeric(cleaned["tahun"], errors="coerce")
    cleaned["produksi"] = pd.to_numeric(cleaned["produksi"], errors="coerce")
    cleaned = cleaned.dropna(subset=["produk", "tahun", "produksi"]).copy()
    cleaned = cleaned[cleaned["tahun"] % 1 == 0].copy()
    cleaned["tahun"] = cleaned["tahun"].astype(int)
    cleaned["produk"] = cleaned["produk"].astype(str).str.strip()
    cleaned["satuan"] = cleaned["satuan"].fillna("Tidak diketahui").astype(str).str.strip()
    cleaned = cleaned[
        (cleaned["produk"] != "")
        & (cleaned["produk"].str.lower() != "nan")
    ].copy()
    cleaned.loc[cleaned["satuan"] == "", "satuan"] = "Tidak diketahui"
    return cleaned.reset_index(drop=True)

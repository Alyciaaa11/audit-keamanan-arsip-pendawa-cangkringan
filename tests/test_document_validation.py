from io import BytesIO
import pytest
from modules.archive.validation import validate_document, MAX_BYTES
from modules.production.preprocessing import load_production_file

@pytest.mark.parametrize('name,data',[('a.pdf',b'fake'),('a.png',b'fake'),('a.docx',b'fake'),('a.pptx',b'fake'),('a.mp4',b'fake'),('a.txt',b''),('a.exe',b'abc')])
def test_invalid(name,data):
    assert not validate_document(name,data)['valid']

def test_text_csv():
    assert validate_document('a.txt',b'hello')['valid']
    assert validate_document('a.csv',b'a,b\n1,2\n')['valid']

def test_pdf():
    from pypdf import PdfWriter
    w=PdfWriter(); w.add_blank_page(width=100,height=100); b=BytesIO(); w.write(b)
    assert validate_document('a.pdf',b.getvalue())['valid']

def test_image():
    from PIL import Image
    b=BytesIO(); Image.new('RGB',(10,10)).save(b,format='PNG')
    assert validate_document('a.png',b.getvalue())['valid']
    assert not validate_document('a.jpg',b.getvalue())['valid']

@pytest.mark.parametrize("layout,count", [("wide", 36), ("long", 24)])
def test_excel_workbook(tmp_path, layout, count):
    from openpyxl import Workbook

    workbook = Workbook()
    sheet = workbook.active
    sheet.title = "Produksi"
    years = range(2020, 2026)
    products = range(1, count // 6 + 1)
    if layout == "wide":
        sheet.append(["Rekap produksi"])
        sheet.append(["Produk", "Satuan", "Periode"])
        sheet.append([None, None, *years])
        for product in products:
            sheet.append([f"Produk {product}", "kg", *[product * 100 + year - 2020 for year in years]])
    else:
        sheet.append(["produk", "satuan", "tahun", "produksi"])
        for product in products:
            for year in years:
                sheet.append([f"Produk {product}", "kg", year, product * 100 + year - 2020])
    path = tmp_path / f"workbook_{layout}.xlsx"
    workbook.save(path)
    assert validate_document(path.name, path.read_bytes())["valid"]
    frame, sheet_name = load_production_file(None, path)
    assert sheet_name == "Produksi"
    assert len(frame) == count
    assert set(frame.columns) == {"produk", "satuan", "tahun", "produksi"}
    assert set(frame["tahun"]) == set(years)
    assert set(frame["satuan"]) == {"kg"}
    assert {(str(r.produk), int(r.tahun), float(r.produksi)) for r in frame.itertuples()} == {
        (f"Produk {product}", year, float(product * 100 + year - 2020))
        for product in products for year in years
    }

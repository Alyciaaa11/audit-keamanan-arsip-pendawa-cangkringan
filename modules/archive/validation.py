"""Basic structural checks, not malware scanning or authenticity verification."""
from pathlib import Path
from io import BytesIO
import csv, zipfile, struct

SUPPORTED = ['pdf','docx','xlsx','xlsm','xls','csv','pptx','jpg','jpeg','png','mp4','mov','txt']
MAX_BYTES = 50 * 1024 * 1024

def validate_document(name, data):
    ext = Path(name).suffix.lower().lstrip('.')
    result = {'valid': False, 'format': ext, 'detail': '', 'level': 'struktur dasar'}
    try:
        if ext not in SUPPORTED: raise ValueError('Format tidak didukung.')
        if not data: raise ValueError('File kosong.')
        if len(data) > MAX_BYTES: raise ValueError('Ukuran melebihi 50 MiB.')
        if ext in ('docx','xlsx','xlsm','pptx'):
            with zipfile.ZipFile(BytesIO(data)) as z:
                if sum(i.file_size for i in z.infolist()) > 200*1024*1024: raise ValueError('Isi terkompresi terlalu besar.')
                required = {'docx':'word/document.xml','pptx':'ppt/presentation.xml','xlsx':'xl/workbook.xml','xlsm':'xl/workbook.xml'}[ext]
                if not {'[Content_Types].xml',required}.issubset(z.namelist()) or z.testzip(): raise ValueError('Struktur Office tidak sesuai atau rusak.')
            if ext in ('xlsx','xlsm'):
                from openpyxl import load_workbook
                w=load_workbook(BytesIO(data),read_only=True); result['sheets']=w.sheetnames; w.close()
        elif ext=='xls':
            import xlrd
            w=xlrd.open_workbook(file_contents=data,on_demand=True); result['sheets']=w.sheet_names(); w.release_resources()
        elif ext=='pdf':
            from pypdf import PdfReader
            p=PdfReader(BytesIO(data),strict=True)
            if p.is_encrypted: raise ValueError('PDF terenkripsi belum dapat diperiksa.')
            result['pages']=len(p.pages)
        elif ext in ('jpg','jpeg','png'):
            from PIL import Image
            with Image.open(BytesIO(data)) as im:
                if im.format != ('PNG' if ext=='png' else 'JPEG'): raise ValueError('Format gambar tidak sesuai ekstensi.')
                if im.width*im.height>40_000_000: raise ValueError('Resolusi gambar terlalu besar.')
                im.verify()
        elif ext in ('mp4','mov'):
            pos=0; types=set()
            while pos<len(data):
                if len(data)-pos<8: raise ValueError('Header media terpotong.')
                size,kind=struct.unpack_from('>I4s',data,pos); header=8
                if size==1:
                    if len(data)-pos<16: raise ValueError('Header media terpotong.')
                    size=struct.unpack_from('>Q',data,pos+8)[0]; header=16
                elif size==0: size=len(data)-pos
                if size<header or pos+size>len(data): raise ValueError('Struktur media terpotong.')
                types.add(kind); pos+=size
            if not {b'moov',b'mdat'}.issubset(types): raise ValueError('Struktur media tidak lengkap.')
            result['level']='container saja; video tidak didekode'
        else:
            text=data.decode('utf-8-sig')
            if not text.strip() or any(ord(c)<32 and c not in '\n\r\t' for c in text): raise ValueError('Teks kosong atau bukan teks UTF-8 yang didukung.')
            if ext=='csv':
                dialect=csv.Sniffer().sniff(text[:8192],delimiters=',;\t')
                rows=list(csv.reader(StringIO(text),dialect,strict=True))
                result['rows']=len(rows)-1; result['irregular_rows']=sum(len(r)!=len(rows[0]) for r in rows[1:])
        result.update(valid=True,detail='Pemeriksaan dasar berhasil.')
    except ImportError: result['detail']='Dependensi pemeriksaan belum terpasang.'
    except Exception as exc: result['detail']=f'File tidak dapat divalidasi: {type(exc).__name__}' if not isinstance(exc,ValueError) else str(exc)
    return result

from io import StringIO

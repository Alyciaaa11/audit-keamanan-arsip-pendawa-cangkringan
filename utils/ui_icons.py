from pathlib import Path
from base64 import b64encode
from functools import lru_cache

@lru_cache(maxsize=5)
def _encoded_icon(name):
    path = Path(__file__).resolve().parents[1] / "assets" / "icons" / (name + ".webp")
    return b64encode(path.read_bytes()).decode("ascii") if path.is_file() else ""

def icon_html(name, size=22):
    data = _encoded_icon(name)
    if not data:
        return ""
    return (f'<img src="data:image/webp;base64,{data}" alt="" '
            f'style="width:{size}px;height:{size}px;object-fit:contain;vertical-align:middle;margin-right:8px;display:inline-block;">')

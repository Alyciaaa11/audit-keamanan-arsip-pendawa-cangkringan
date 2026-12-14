"""Normalisasi identitas nama arsip untuk pencarian registry."""
from pathlib import Path


def filename_key(filename: str) -> str:
    return Path(str(filename)).name.strip().casefold()

"""Gọi các công cụ ngoài của lớp 1: ExifTool, Binwalk, YARA.

Mọi công cụ đều là tùy chọn: nếu máy chưa cài, hàm trả về None và
hệ thống vẫn chạy với phần phân tích cấu trúc thuần Python (structure.py).
Không công cụ nào gửi dữ liệu ra mạng.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from .structure import Finding

RULES_DIR = Path(__file__).resolve().parents[2] / "rules"


def exiftool_metadata(path: str) -> dict | None:
    """Đọc metadata bằng ExifTool (định dạng JSON). Trả về None nếu chưa cài."""
    exe = shutil.which("exiftool")
    if not exe:
        return None
    res = subprocess.run([exe, "-j", "-G1", "-a", "-u", "-b", "-n", path],
                         capture_output=True, timeout=30)
    try:
        return json.loads(res.stdout.decode("utf-8", "replace"))[0]
    except (ValueError, IndexError):
        return None


def exiftool_findings(meta: dict | None) -> list[Finding]:
    """Cảnh báo dựa trên cảnh báo/lỗi mà ExifTool tự báo (ví dụ dữ liệu thừa sau ảnh)."""
    if not meta:
        return []
    out = []
    for key, value in meta.items():
        if key.endswith(":Warning") or key.endswith(":Error"):
            out.append(Finding("warn", "EXIFTOOL", f"ExifTool: {value}"))
    return out


def binwalk_findings(path: str) -> list[Finding] | None:
    """Liệt kê các tệp con mà Binwalk nhận ra bên trong ảnh (không trích xuất)."""
    exe = shutil.which("binwalk")
    if not exe:
        return None
    res = subprocess.run([exe, path], capture_output=True, timeout=60, text=True)
    out = []
    lines = [ln for ln in res.stdout.splitlines() if ln[:1].isdigit()]
    for ln in lines[1:]:            # dòng đầu là chính ảnh
        parts = ln.split(None, 2)
        if len(parts) == 3:
            out.append(Finding("warn", "BINWALK", f"Binwalk: {parts[2]}", int(parts[0])))
    return out


def yara_findings(path: str, rules_dir: Path = RULES_DIR) -> list[Finding] | None:
    """Quét tệp bằng các luật YARA trong thư mục rules/ (cần gói yara-python)."""
    try:
        import yara  # type: ignore
    except ImportError:
        return None
    files = {p.stem: str(p) for p in rules_dir.glob("*.yar")}
    if not files:
        return []
    rules = yara.compile(filepaths=files)
    return [Finding("alert", "YARA", f"YARA khớp luật {m.rule}"
                    + (f" ({m.meta.get('mo_ta')})" if m.meta.get("mo_ta") else ""))
            for m in rules.match(path, timeout=30)]

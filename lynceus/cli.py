"""Giao diện dòng lệnh: python -m lynceus.cli <tệp hoặc thư mục> [--json]."""
from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import asdict
from pathlib import Path

from .layer1 import tools
from .layer1.structure import analyze_file

IMAGE_EXT = {".jpg", ".jpeg", ".png", ".gif", ".bmp"}


def scan(path: str, use_tools: bool = True) -> dict:
    t0 = time.perf_counter()
    rep = analyze_file(path)
    used = ["cấu trúc"]
    if use_tools:
        meta = tools.exiftool_metadata(path)
        if meta is not None:
            used.append("ExifTool")
            rep.findings += tools.exiftool_findings(meta)
        for name, fn in (("Binwalk", tools.binwalk_findings), ("YARA", tools.yara_findings)):
            res = fn(path)
            if res is not None:
                used.append(name)
                rep.findings += res
    out = asdict(rep)
    out["ket_luan"] = rep.verdict
    out["cong_cu"] = used
    out["thoi_gian_ms"] = round((time.perf_counter() - t0) * 1000, 1)
    return out


def iter_files(target: str):
    p = Path(target)
    if p.is_dir():
        yield from (str(f) for f in sorted(p.rglob("*")) if f.suffix.lower() in IMAGE_EXT)
    else:
        yield str(p)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="lynceus", description="Lynceus (Mắt Thần): kiểm tra dữ liệu và mã độc ẩn giấu trong tập tin ảnh (lớp 1)")
    ap.add_argument("target", help="tệp ảnh hoặc thư mục")
    ap.add_argument("--json", action="store_true", help="in kết quả dạng JSON")
    ap.add_argument("--khong-cong-cu-ngoai", action="store_true", help="chỉ dùng phân tích cấu trúc thuần Python")
    args = ap.parse_args(argv)
    worst = 0
    for f in iter_files(args.target):
        r = scan(f, use_tools=not args.khong_cong_cu_ngoai)
        worst = max(worst, {"SẠCH": 0, "NGHI NGỜ": 1, "NGUY HIỂM": 2}[r["ket_luan"]])
        if args.json:
            print(json.dumps(r, ensure_ascii=False))
            continue
        print(f"{r['ket_luan']:<10} {f}  [{r['fmt']}, {r['thoi_gian_ms']} ms, {', '.join(r['cong_cu'])}]")
        for x in r["findings"]:
            if x["level"] != "info":
                where = f" @ {x['offset']}" if x["offset"] is not None else ""
                print(f"    - [{x['level']}] {x['message']}{where}")
    return worst


if __name__ == "__main__":
    sys.exit(main())

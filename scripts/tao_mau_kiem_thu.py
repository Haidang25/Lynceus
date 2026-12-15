"""Sinh mẫu kiểm thử VÔ HẠI cho lớp 1 (chạy trong máy ảo cô lập).

Payload là chuỗi kiểm thử EICAR (chuẩn công nghiệp, không phải mã độc thật)
và các đoạn văn bản giả lập lệnh. Chuỗi EICAR được ghép lúc chạy để mã nguồn
không bị phần mềm diệt virus cách ly.

Cách dùng: python scripts/tao_mau_kiem_thu.py <thư_mục_ra> [--so-anh N]
"""
from __future__ import annotations

import argparse
import io
import random
import struct
import sys
import zipfile
import zlib
from pathlib import Path

from PIL import Image

EICAR = ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS" + "-TEST-FILE!$H+H*").encode()
FAKE_PS = b"powershell -nop -w hidden -c \"IEX([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('ZWNobyB0ZXN0')))\""
FAKE_PE = b"MZ" + b"\x90" * 58 + struct.pack("<I", 64) + b"PE\x00\x00" + b"\x00" * 64 + b"This program cannot be run in DOS mode"


def base_image(fmt: str, seed: int) -> bytes:
    rnd = random.Random(seed)
    img = Image.new("RGB", (128, 128), tuple(rnd.randrange(256) for _ in range(3)))
    for _ in range(40):
        x, y = rnd.randrange(128), rnd.randrange(128)
        img.paste(tuple(rnd.randrange(256) for _ in range(3)), (x, y, min(128, x + 20), min(128, y + 20)))
    buf = io.BytesIO()
    img.save(buf, {"JPEG": "JPEG", "PNG": "PNG", "GIF": "GIF", "BMP": "BMP"}[fmt])
    return buf.getvalue()


def png_chunk(ctype: bytes, body: bytes) -> bytes:
    return struct.pack(">I", len(body)) + ctype + body + struct.pack(">I", zlib.crc32(ctype + body))


def in_metadata(fmt: str, data: bytes, payload: bytes) -> bytes:
    if fmt == "JPEG":   # chèn segment COM ngay sau SOI
        return data[:2] + b"\xff\xfe" + struct.pack(">H", len(payload) + 2) + payload + data[2:]
    if fmt == "PNG":    # chèn chunk tEXt trước IEND
        return data[:-12] + png_chunk(b"tEXt", b"Comment\x00" + payload) + data[-12:]
    if fmt == "GIF":    # chèn Comment Extension trước trailer
        blocks = b"".join(bytes([len(payload[i:i + 255])]) + payload[i:i + 255] for i in range(0, len(payload), 255))
        return data[:-1] + b"\x21\xfe" + blocks + b"\x00" + data[-1:]
    # BMP: đặt payload vào khoảng trống giữa header và vùng điểm ảnh, cập nhật bfOffBits, bfSize
    off = struct.unpack("<I", data[10:14])[0]
    new = bytearray(data[:off] + payload + data[off:])
    struct.pack_into("<I", new, 10, off + len(payload))
    struct.pack_into("<I", new, 2, len(new))
    return bytes(new)


def polyglot_zip(data: bytes, payload: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("readme.txt", payload)
    return data + buf.getvalue()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--so-anh", type=int, default=5, help="số ảnh gốc cho mỗi định dạng")
    a = ap.parse_args(argv)
    out = Path(a.out)
    (out / "sach").mkdir(parents=True, exist_ok=True)
    (out / "doc").mkdir(parents=True, exist_ok=True)
    ext = {"JPEG": "jpg", "PNG": "png", "GIF": "gif", "BMP": "bmp"}
    n = 0
    for fmt in ext:
        for k in range(a.so_anh):
            data = base_image(fmt, seed=k)
            (out / "sach" / f"{fmt.lower()}_{k}.{ext[fmt]}").write_bytes(data)
            variants = {
                "eof_eicar": data + EICAR,
                "eof_pe": data + FAKE_PE,
                "meta_ps": in_metadata(fmt, data, FAKE_PS),
                "meta_eicar": in_metadata(fmt, data, EICAR),
                "polyglot_zip": polyglot_zip(data, EICAR),
            }
            for name, blob in variants.items():
                (out / "doc" / f"{fmt.lower()}_{k}_{name}.{ext[fmt]}").write_bytes(blob)
                n += 1
    print(f"Đã tạo {4 * a.so_anh} ảnh sạch và {n} ảnh mẫu payload vô hại trong {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

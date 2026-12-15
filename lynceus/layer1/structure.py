"""Lớp 1: phân tích cấu trúc tệp ảnh (JPEG, PNG, GIF, BMP).

Chỉ dùng thư viện chuẩn của Python để chạy được hoàn toàn offline.
Mỗi hàm phân tích trả về danh sách Finding; mức độ:
  - "info":    thông tin, không cảnh báo
  - "warn":    bất thường cấu trúc, cần xem xét
  - "alert":   có dấu hiệu mã độc/tệp thực thi nhúng
"""
from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field

# Ngưỡng kích thước (byte) để coi một vùng metadata/chú thích là "lớn bất thường".
LARGE_SEGMENT = 64 * 1024

# Chữ ký tệp/đoạn mã thường thấy khi nhúng mã độc. Mỗi mục: (tên, regex bytes).
SIGNATURES: list[tuple[str, bytes]] = [
    ("Tệp thực thi Windows (PE, 'MZ...PE')", rb"MZ.{58,1024}?PE\x00\x00"),
    ("Tệp thực thi Linux (ELF)", rb"\x7fELF[\x01\x02]"),
    ("Kho nén ZIP (PK)", rb"PK\x03\x04"),
    ("Kho nén RAR", rb"Rar!\x1a\x07"),
    ("Kho nén 7z", rb"7z\xbc\xaf\x27\x1c"),
    ("Thẻ HTML/script", rb"(?i)<\s*(script|html|iframe|svg)\b"),
    ("Lệnh PowerShell", rb"(?i)(powershell|invoke-expression|\biex\b|frombase64string)"),
    ("Lệnh shell", rb"(?i)(/bin/sh|/bin/bash|cmd\.exe|wscript|cscript)"),
    ("Mã PHP", rb"(?i)<\?php"),
    ("Chuỗi kiểm thử EICAR", rb"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"),
]


@dataclass
class Finding:
    level: str          # info | warn | alert
    code: str           # mã ngắn, ví dụ TRAILING_DATA
    message: str        # mô tả tiếng Việt
    offset: int | None = None
    length: int | None = None


@dataclass
class Report:
    path: str
    fmt: str
    size: int
    findings: list[Finding] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        levels = {f.level for f in self.findings}
        if "alert" in levels:
            return "NGUY HIỂM"
        if "warn" in levels:
            return "NGHI NGỜ"
        return "SẠCH"


def detect_format(data: bytes) -> str:
    """Nhận dạng định dạng theo magic bytes, không tin phần mở rộng tên tệp."""
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "GIF"
    if data.startswith(b"BM") and len(data) >= 26:
        return "BMP"
    return "UNKNOWN"


def scan_signatures(blob: bytes, base_offset: int, where: str) -> list[Finding]:
    out = []
    for name, pattern in SIGNATURES:
        m = re.search(pattern, blob, re.DOTALL)
        if m:
            out.append(Finding("alert", "SIGNATURE", f"{where}: phát hiện {name}",
                               base_offset + m.start(), len(m.group(0))))
    return out


# --------------------------------------------------------------------- JPEG
def _jpeg_end_of_image(data: bytes, findings: list[Finding]) -> int | None:
    """Duyệt các segment JPEG đến hết ảnh chính, trả về vị trí ngay sau EOI."""
    i = 2
    n = len(data)
    while i + 2 <= n:
        if data[i] != 0xFF:
            findings.append(Finding("warn", "JPEG_BAD_MARKER", "Cấu trúc segment JPEG không hợp lệ", i))
            return None
        marker = data[i + 1]
        if marker == 0xFF:          # byte đệm
            i += 1
            continue
        if marker == 0xD9:          # EOI không có ảnh
            return i + 2
        if 0xD0 <= marker <= 0xD7 or marker == 0x01:
            i += 2
            continue
        if i + 4 > n:
            break
        seg_len = struct.unpack(">H", data[i + 2:i + 4])[0]
        seg = data[i + 4:i + 2 + seg_len]
        if marker == 0xFE or 0xE0 <= marker <= 0xEF:   # COM hoặc APPn
            name = "COM" if marker == 0xFE else f"APP{marker - 0xE0}"
            if seg_len > LARGE_SEGMENT:
                findings.append(Finding("warn", "LARGE_SEGMENT",
                                        f"Segment {name} lớn bất thường ({seg_len} byte)", i, seg_len))
            findings += scan_signatures(seg, i + 4, f"Segment {name}")
        if marker == 0xDA:          # SOS: dữ liệu entropy đến marker kế tiếp (trừ RST, FF00)
            j = i + 2 + seg_len
            while j + 1 < n:
                if data[j] == 0xFF and data[j + 1] not in (0x00,) and not (0xD0 <= data[j + 1] <= 0xD7):
                    break
                j += 1
            i = j
            continue
        i += 2 + seg_len
    return None


def _motion_photo_tail(data: bytes) -> int:
    """Độ dài phần video Motion Photo khai báo trong XMP (0 nếu không có).

    Theo đặc tả Android Motion Photo 1.0, video nối sau ảnh chính,
    độ dài khai báo ở thuộc tính Item:Length với Semantic="MotionPhoto".
    """
    m = re.search(rb'Item:Semantic="MotionPhoto"[^>]*?Item:Length="(\d+)"', data[:256 * 1024], re.DOTALL)
    if not m:
        m = re.search(rb'Item:Length="(\d+)"[^>]*?Item:Semantic="MotionPhoto"', data[:256 * 1024], re.DOTALL)
    return int(m.group(1)) if m else 0


def analyze_jpeg(data: bytes) -> list[Finding]:
    findings: list[Finding] = []
    end = _jpeg_end_of_image(data, findings)
    if end is None:
        findings.append(Finding("warn", "NO_EOI", "Không tìm thấy marker kết thúc ảnh (EOI)"))
        return findings
    return findings + _check_trailing(data, end, allowed_tail=_motion_photo_tail(data))


# ---------------------------------------------------------------------- PNG
KNOWN_PNG_CHUNKS = {
    b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"cHRM", b"gAMA", b"iCCP", b"sBIT", b"sRGB",
    b"cICP", b"mDCV", b"cLLI", b"tEXt", b"zTXt", b"iTXt", b"bKGD", b"hIST", b"pHYs", b"sPLT",
    b"eXIf", b"tIME", b"acTL", b"fcTL", b"fdAT",
}


def analyze_png(data: bytes) -> list[Finding]:
    import zlib
    findings: list[Finding] = []
    i = 8
    n = len(data)
    while i + 12 <= n:
        length, ctype = struct.unpack(">I4s", data[i:i + 8])
        body = data[i + 8:i + 8 + length]
        crc_ok = len(body) == length and i + 12 + length <= n and \
            struct.unpack(">I", data[i + 8 + length:i + 12 + length])[0] == zlib.crc32(ctype + body)
        if not crc_ok:
            findings.append(Finding("warn", "PNG_BAD_CRC", f"Chunk {ctype!r} sai CRC hoặc bị cắt", i))
        if ctype not in KNOWN_PNG_CHUNKS:
            findings.append(Finding("warn", "PNG_UNKNOWN_CHUNK",
                                    f"Chunk không chuẩn {ctype.decode('latin1')!r} ({length} byte)", i, length))
        if ctype in (b"tEXt", b"zTXt", b"iTXt") or ctype not in KNOWN_PNG_CHUNKS:
            text = body
            if ctype == b"zTXt":
                try:
                    text = zlib.decompress(body.split(b"\x00", 1)[1][1:])
                except Exception:
                    pass
            if length > LARGE_SEGMENT:
                findings.append(Finding("warn", "LARGE_SEGMENT",
                                        f"Chunk {ctype.decode('latin1')} lớn bất thường ({length} byte)", i, length))
            findings += scan_signatures(text, i + 8, f"Chunk {ctype.decode('latin1')}")
        i += 12 + length
        if ctype == b"IEND":
            return findings + _check_trailing(data, i)
    findings.append(Finding("warn", "NO_IEND", "Không tìm thấy chunk IEND"))
    return findings


# ---------------------------------------------------------------------- GIF
def _skip_sub_blocks(data: bytes, i: int) -> tuple[int, bytes]:
    chunks = []
    while i < len(data):
        size = data[i]
        i += 1
        if size == 0:
            break
        chunks.append(data[i:i + size])
        i += size
    return i, b"".join(chunks)


def analyze_gif(data: bytes) -> list[Finding]:
    findings: list[Finding] = []
    flags = data[10]
    i = 13
    if flags & 0x80:
        i += 3 * (2 ** ((flags & 0x07) + 1))
    while i < len(data):
        b = data[i]
        if b == 0x3B:               # trailer
            return findings + _check_trailing(data, i + 1)
        if b == 0x21:               # extension
            label = data[i + 1]
            start = i
            i, payload = _skip_sub_blocks(data, i + 2)
            if label in (0xFE, 0xFF):
                name = "Comment Extension" if label == 0xFE else "Application Extension"
                if len(payload) > LARGE_SEGMENT:
                    findings.append(Finding("warn", "LARGE_SEGMENT",
                                            f"{name} lớn bất thường ({len(payload)} byte)", start))
                findings += scan_signatures(payload, start, name)
            continue
        if b == 0x2C:               # image descriptor
            lflags = data[i + 9]
            i += 10
            if lflags & 0x80:
                i += 3 * (2 ** ((lflags & 0x07) + 1))
            i += 1                  # LZW min code size
            i, _ = _skip_sub_blocks(data, i)
            continue
        findings.append(Finding("warn", "GIF_BAD_BLOCK", f"Khối GIF không hợp lệ (0x{b:02X})", i))
        return findings
    findings.append(Finding("warn", "NO_TRAILER", "Không tìm thấy byte kết thúc GIF (0x3B)"))
    return findings


# ---------------------------------------------------------------------- BMP
def analyze_bmp(data: bytes) -> list[Finding]:
    findings: list[Finding] = []
    bf_size, = struct.unpack("<I", data[2:6])
    off_bits, = struct.unpack("<I", data[10:14])
    dib_size, = struct.unpack("<I", data[14:18])
    gap_start = 14 + dib_size
    if dib_size == 40 and len(data) >= 54:
        bit_count, = struct.unpack("<H", data[28:30])
        clr_used, = struct.unpack("<I", data[46:50])
        if bit_count <= 8:
            gap_start += 4 * (clr_used or 2 ** bit_count)
    if off_bits > gap_start:
        gap = data[gap_start:off_bits]
        if gap.strip(b"\x00"):
            findings.append(Finding("warn", "BMP_GAP_DATA",
                                    f"Có {len(gap)} byte dữ liệu giữa header và vùng điểm ảnh", gap_start, len(gap)))
            findings += scan_signatures(gap, gap_start, "Khoảng trống header BMP")
    end = bf_size if 0 < bf_size <= len(data) else len(data)
    return findings + _check_trailing(data, end)


# ------------------------------------------------------------------- chung
def _check_trailing(data: bytes, end: int, allowed_tail: int = 0) -> list[Finding]:
    tail = data[end:]
    if not tail:
        return []
    out: list[Finding] = []
    video_start = len(tail) - allowed_tail
    if allowed_tail >= 8 and video_start >= 0 and tail[video_start + 4:video_start + 8] == b"ftyp":
        out.append(Finding("info", "MOTION_PHOTO", "Video Motion Photo hợp lệ nối sau ảnh (theo khai báo XMP)",
                           end + video_start, allowed_tail))
        tail = tail[:video_start]   # phần đệm (Padding) giữa ảnh và video, nếu có
        if not tail.strip(b"\x00"):
            return out
    if not tail.strip(b"\x00"):
        return out + [Finding("info", "TRAILING_PADDING", f"{len(tail)} byte 0x00 đệm sau điểm kết thúc ảnh", end)]
    out.append(Finding("warn", "TRAILING_DATA",
                       f"Có {len(tail)} byte dữ liệu sau điểm kết thúc hợp lệ của ảnh", end, len(tail)))
    return out + scan_signatures(tail, end, "Dữ liệu sau điểm kết thúc")


ANALYZERS = {"JPEG": analyze_jpeg, "PNG": analyze_png, "GIF": analyze_gif, "BMP": analyze_bmp}


def analyze_bytes(data: bytes, path: str = "<bytes>") -> Report:
    fmt = detect_format(data)
    rep = Report(path, fmt, len(data))
    if fmt == "UNKNOWN":
        rep.findings.append(Finding("warn", "UNKNOWN_FORMAT", "Không nhận dạng được định dạng ảnh"))
        return rep
    try:
        rep.findings += ANALYZERS[fmt](data)
    except (struct.error, IndexError) as exc:
        rep.findings.append(Finding("warn", "PARSE_ERROR", f"Lỗi phân tích cấu trúc {fmt}: {exc}"))
    # Polyglot: chữ ký định dạng khác ngay ở đầu tệp hoặc ZIP central directory ở cuối tệp.
    if b"PK\x05\x06" in data[-65557:] and not any(f.code == "SIGNATURE" and "ZIP" in f.message for f in rep.findings):
        rep.findings.append(Finding("alert", "POLYGLOT_ZIP", "Tệp vừa là ảnh vừa là kho ZIP (polyglot)"))
    return rep


def analyze_file(path: str) -> Report:
    with open(path, "rb") as fh:
        return analyze_bytes(fh.read(), path)

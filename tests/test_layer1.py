import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from lynceus.layer1.structure import analyze_bytes, analyze_file  # noqa: E402
import tao_mau_kiem_thu as gen  # noqa: E402

FORMATS = ["JPEG", "PNG", "GIF", "BMP"]


@pytest.mark.parametrize("fmt", FORMATS)
def test_anh_sach_khong_canh_bao(fmt):
    for seed in range(3):
        rep = analyze_bytes(gen.base_image(fmt, seed))
        assert rep.fmt == fmt
        assert rep.verdict == "SẠCH", rep.findings


@pytest.mark.parametrize("fmt", FORMATS)
def test_payload_sau_eof(fmt):
    rep = analyze_bytes(gen.base_image(fmt, 0) + gen.EICAR)
    assert rep.verdict == "NGUY HIỂM"
    assert any(f.code == "TRAILING_DATA" for f in rep.findings)


@pytest.mark.parametrize("fmt", FORMATS)
def test_payload_trong_metadata(fmt):
    rep = analyze_bytes(gen.in_metadata(fmt, gen.base_image(fmt, 1), gen.FAKE_PS))
    assert rep.verdict == "NGUY HIỂM", rep.findings


@pytest.mark.parametrize("fmt", FORMATS)
def test_polyglot_zip(fmt):
    rep = analyze_bytes(gen.polyglot_zip(gen.base_image(fmt, 2), b"hello"))
    assert rep.verdict == "NGUY HIỂM"


def test_motion_photo_khong_bao_sai():
    jpg = gen.base_image("JPEG", 0)
    video = b"\x00\x00\x00\x18ftypmp42" + b"\x00" * 100
    xmp = (b'<x:xmpmeta><Container:Directory><rdf:Seq><rdf:li><Container:Item Item:Mime="video/mp4" '
           b'Item:Semantic="MotionPhoto" Item:Length="' + str(len(video)).encode() + b'"/></rdf:li></rdf:Seq>'
           b'</Container:Directory></x:xmpmeta>')
    app1 = b"\xff\xe1" + (len(xmp) + 2).to_bytes(2, "big") + xmp
    rep = analyze_bytes(jpg[:2] + app1 + jpg[2:] + video)
    assert rep.verdict == "SẠCH", rep.findings


def test_cli_va_bo_sinh_mau(tmp_path):
    gen.main([str(tmp_path), "--so-anh", "2"])
    sach = [analyze_file(str(p)).verdict for p in (tmp_path / "sach").iterdir()]
    doc = [analyze_file(str(p)).verdict for p in (tmp_path / "doc").iterdir()]
    assert set(sach) == {"SẠCH"}
    assert set(doc) == {"NGUY HIỂM"}
    r = subprocess.run([sys.executable, "-m", "lynceus.cli", str(tmp_path / "doc"), "--khong-cong-cu-ngoai"],
                       cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 2 and "NGUY HIỂM" in r.stdout

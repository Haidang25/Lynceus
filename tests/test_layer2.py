import numpy as np
import pytest

from lynceus.layer2.model import high_pass_kernels


def test_nhan_loc_thong_cao_tong_bang_0():
    k = high_pass_kernels()
    assert k.shape == (5, 1, 5, 5)
    assert np.allclose(k.sum(axis=(1, 2, 3)), 0, atol=1e-6)


def test_mo_hinh_chay_duoc():
    torch = pytest.importorskip("torch")
    from lynceus.layer2.model import StegoCNN, predict_proba
    p = predict_proba(StegoCNN(), np.random.randint(0, 256, (256, 256), dtype=np.uint8))
    assert 0.0 <= p <= 1.0

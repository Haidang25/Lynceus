"""Lớp 2: mô hình CNN steganalysis cho miền điểm ảnh (bản khung).

Kiến trúc theo hướng Yedroudj-Net (Yedroudj, Comby, Chaumont, ICASSP 2018):
  - Lớp tiền xử lý cố định gồm các bộ lọc thông cao (high-pass filter) để lấy
    phần dư nhiễu, nơi tín hiệu giấu tin nằm. Bản khung dùng 1 nhân KV 5x5 và
    các nhân bậc 1-2; tuần 2 sẽ thay bằng đủ 30 nhân SRM.
  - Khối tích chập + BatchNorm + hàm kích hoạt, chưa pooling ở các lớp đầu.
  - Lớp cuối: 2 lớp (ảnh sạch / ảnh có giấu tin).

Đây là khung để dựng môi trường và kiểm thử đường ống; kiến trúc chính thức
chốt ở tuần 2 sau khi đọc kỹ SRM, Xu-Net, Ye-Net, SRNet.
"""
from __future__ import annotations

import numpy as np

try:
    import torch
    from torch import nn
except ImportError:  # cho phép import gói khi chưa cài PyTorch
    torch = None
    nn = None


def high_pass_kernels() -> np.ndarray:
    """Trả về mảng (K, 1, 5, 5) các nhân lọc thông cao, đặt giữa trong cửa sổ 5x5."""
    kv = np.array([[-1, 2, -2, 2, -1],
                   [2, -6, 8, -6, 2],
                   [-2, 8, -12, 8, -2],
                   [2, -6, 8, -6, 2],
                   [-1, 2, -2, 2, -1]], dtype=np.float32) / 12.0
    first = np.zeros((5, 5), np.float32)
    first[2, 2], first[2, 3] = -1, 1
    second = np.zeros((5, 5), np.float32)
    second[2, 1:4] = [1, -2, 1]
    first_v, second_v = first.T.copy(), second.T.copy()
    return np.stack([kv, first, first_v, second, second_v])[:, None]


if nn is not None:
    class TLU(nn.Module):
        """Truncated Linear Unit: cắt giá trị trong [-T, T] (dùng ở lớp đầu)."""

        def __init__(self, t: float = 3.0):
            super().__init__()
            self.t = t

        def forward(self, x):
            return torch.clamp(x, -self.t, self.t)

    def _block(cin, cout, pool=True, act=None):
        layers = [nn.Conv2d(cin, cout, 3, padding=1, bias=False), nn.BatchNorm2d(cout), act or nn.ReLU()]
        if pool:
            layers.append(nn.AvgPool2d(5, stride=2, padding=2))
        return nn.Sequential(*layers)

    class StegoCNN(nn.Module):
        def __init__(self):
            super().__init__()
            k = torch.from_numpy(high_pass_kernels())
            self.hpf = nn.Conv2d(1, k.shape[0], 5, padding=2, bias=False)
            self.hpf.weight = nn.Parameter(k, requires_grad=False)
            self.features = nn.Sequential(
                _block(k.shape[0], 30, pool=False, act=TLU(3.0)),
                _block(30, 30, pool=True),
                _block(30, 32, pool=True),
                _block(32, 64, pool=True),
                _block(64, 128, pool=True),
                _block(128, 256, pool=False),
                nn.AdaptiveAvgPool2d(1),
            )
            self.classifier = nn.Sequential(nn.Flatten(), nn.Linear(256, 256), nn.ReLU(), nn.Linear(256, 2))

        def forward(self, x):          # x: (B, 1, H, W), giá trị điểm ảnh 0..255
            return self.classifier(self.features(self.hpf(x)))


def predict_proba(model, gray: np.ndarray) -> float:
    """Xác suất ảnh có giấu tin. gray: mảng 2 chiều uint8 (ảnh xám)."""
    if torch is None:
        raise RuntimeError("Chưa cài PyTorch; lớp 2 chưa chạy được")
    model.eval()
    with torch.no_grad():
        x = torch.from_numpy(gray.astype(np.float32))[None, None]
        return torch.softmax(model(x), dim=1)[0, 1].item()

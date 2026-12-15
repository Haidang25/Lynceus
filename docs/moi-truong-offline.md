# Dựng môi trường thí nghiệm cô lập (việc T3, 15/12/2026)

Mục tiêu: một máy ảo không có mạng để sinh và quét mẫu payload, cùng bộ cài đặt mang vào bằng tệp.
Huấn luyện CNN dùng ảnh BOSSbase/ALASKA2 (không chứa mã độc) nên có thể chạy trên máy có GPU,
miễn là ngắt mạng khi xử lý dữ liệu nghiệp vụ.

## 1. Chuẩn bị trên máy có Internet

1. Tải Ubuntu 24.04 LTS (bản server hoặc desktop) và VirtualBox (hoặc KVM/virt-manager nếu máy chủ là Linux).
2. Tạo thư mục `bo-cai/` rồi tải sẵn gói Python dạng wheel (cùng phiên bản Python với máy ảo):
   ```bash
   pip download -r requirements.txt -d bo-cai/wheels
   # PyTorch bản CPU, nhẹ hơn nhiều so với bản GPU:
   pip download torch --index-url https://download.pytorch.org/whl/cpu -d bo-cai/wheels
   ```
3. Tải gói hệ thống trong một máy Ubuntu 24.04 cùng phiên bản (có mạng):
   ```bash
   cd bo-cai/deb && apt-get download libimage-exiftool-perl binwalk yara
   ```
   Nếu thiếu phụ thuộc, dùng `apt-get install --download-only <gói>` rồi chép các tệp trong `/var/cache/apt/archives/`.
4. Chép mã nguồn `lynceus/` vào `bo-cai/`, đóng gói thành một ảnh ISO hoặc tệp nén để đưa vào máy ảo.

## 2. Tạo máy ảo

1. Tạo máy ảo Ubuntu, 4 CPU, 8 GB RAM, 60 GB đĩa.
2. Cài hệ điều hành xong thì TẮT card mạng: VirtualBox > Settings > Network > bỏ chọn "Enable Network Adapter"
   (hoặc chọn "Not attached"). Tắt luôn Shared Clipboard và Drag'n'Drop.
3. Gắn `bo-cai` dưới dạng ổ CD (ISO) hoặc thư mục chia sẻ CHỈ ĐỌC; tháo ra sau khi cài.

## 3. Cài đặt trong máy ảo (không mạng)

```bash
sudo dpkg -i /media/cdrom/deb/*.deb
python3 -m venv ~/venv && source ~/venv/bin/activate
pip install --no-index --find-links /media/cdrom/wheels -r requirements.txt
python -m pytest -q tests        # phải đạt hết, kể cả kiểm thử PyTorch
exiftool -ver && binwalk --help | head -1 && yara --version
```

## 4. Chụp snapshot

Chụp snapshot "sach-sau-cai-dat" ngay sau khi cài xong. Sau mỗi đợt thí nghiệm với mẫu payload,
có thể quay về snapshot này.

## 5. Quy tắc khi làm việc

- Mẫu payload chỉ sinh và lưu trong máy ảo; không chép ra máy thật.
- Kết quả (bảng số liệu, biểu đồ) chép ra qua thư mục chia sẻ một chiều hoặc ISO, không kèm mẫu.
- Ghi lại phiên bản công cụ (`exiftool -ver`, `yara --version`, `pip freeze`) vào báo cáo để tái lập kết quả.

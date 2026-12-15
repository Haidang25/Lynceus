# Lynceus (Mắt Thần): See What's Hidden

**Lynceus** là công cụ phát hiện dữ liệu và mã độc ẩn giấu trong tập tin ảnh, kết hợp phân tích
cấu trúc tệp với học sâu (CNN steganalysis). Tên công cụ lấy theo Lynceus, nhân vật thần thoại
Hy Lạp có đôi mắt nhìn xuyên mọi vật.

- Đề tài: *Nghiên cứu xây dựng hệ thống phát hiện dữ liệu và mã độc ẩn giấu trong tập tin ảnh
  dựa trên học sâu ứng dụng trong lực lượng CAND*.
- Tên tiếng Anh: *Lynceus: A Two-Layer Deep Learning System for Detecting Hidden Data and Malware in Images*.

Mã nguồn đề tài NCKH học viên 2026-2027, Học viện Kỹ thuật và Công nghệ An ninh.
Hệ thống chạy hoàn toàn offline, không gửi ảnh hay dữ liệu ra ngoài.

## Kiến trúc hai lớp

| Lớp | Nhiệm vụ | Định dạng | Trạng thái |
| --- | --- | --- | --- |
| 1. Phân tích cấu trúc | Phát hiện mã độc nhúng: dữ liệu sau điểm kết thúc ảnh, payload trong metadata/chú thích, tệp polyglot, khớp luật YARA | JPEG, PNG, GIF, BMP | Chạy được (bản đầu) |
| 2. CNN steganalysis | Phát hiện dữ liệu ẩn trong điểm ảnh/hệ số DCT; báo "có dữ liệu ẩn", không khẳng định là mã độc | Một miền, chốt với GVHD 19/12 | Khung mô hình, chưa huấn luyện |

## Cấu trúc thư mục

```
lynceus/layer1/structure.py   phân tích cấu trúc thuần Python (không phụ thuộc ngoài)
lynceus/layer1/tools.py       gọi ExifTool, Binwalk, YARA nếu đã cài (tùy chọn)
lynceus/layer2/model.py       khung CNN (bộ lọc thông cao + khối tích chập, hướng Yedroudj-Net)
lynceus/cli.py                giao diện dòng lệnh
rules/anh_nhung_ma.yar        luật YARA khởi đầu
scripts/tao_mau_kiem_thu.py   sinh mẫu payload VÔ HẠI (EICAR, lệnh giả) cho 4 định dạng
tests/                        kiểm thử tự động
docs/moi-truong-offline.md    hướng dẫn dựng máy ảo cô lập và cài đặt offline
```

## Chạy thử

```bash
python -m pytest -q tests                              # kiểm thử
python scripts/tao_mau_kiem_thu.py mau --so-anh 5      # sinh 20 ảnh sạch, 100 ảnh mẫu
python -m lynceus.cli mau/doc                          # quét thư mục
python -m lynceus.cli anh.jpg --json                   # xuất JSON
```

Mã thoát: 0 = sạch, 1 = nghi ngờ, 2 = nguy hiểm.

Kết quả kiểm tra ngày 14/12/2026 (Python 3, có yara-python, chưa có ExifTool/Binwalk/PyTorch):
19 kiểm thử đạt, 1 bỏ qua (cần PyTorch); 60/60 mẫu payload bị báo NGUY HIỂM, 12/12 ảnh sạch báo SẠCH.
Đây mới là mẫu tự sinh đơn giản, chưa phải số liệu đánh giá của đề tài.

## Ghi chú an toàn

Chỉ dùng payload vô hại (chuỗi kiểm thử EICAR, lệnh giả không chạy được). Chuỗi EICAR được ghép
lúc chạy để mã nguồn không bị phần mềm diệt virus cách ly, nhưng ảnh mẫu sinh ra VẪN sẽ bị
phần mềm diệt virus báo: hãy sinh và lưu chúng trong máy ảo cô lập.

## Hạn chế đã biết

- Ảnh Motion Photo (Android) được nhận diện theo khai báo XMP; các kiểu dữ liệu nối thêm hợp lệ
  khác của điện thoại (ví dụ Samsung) chưa có danh sách trừ, có thể gây cảnh báo sai.
- Payload đã mã hóa/XOR sau EOF chỉ được báo NGHI NGỜ (không có chữ ký để khớp).
- Lớp 2 chưa huấn luyện; kiến trúc chính thức chốt ở tuần 2.

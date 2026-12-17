# Core Engine

Core Engine nạp rule cú pháp Snort, đánh giá event đã chuẩn hóa cùng ngữ cảnh flow và phát một Detection Event cho mỗi rule khớp.

| Thành phần | Trách nhiệm |
| --- | --- |
| [Rule Loader](loader.py) | Đọc rule từ các file được cấu hình, bỏ qua comment và áp dụng tùy chọn tắt rule. |
| [Rule Parser](parser.py) | Phân tích header và option, phân loại rule hợp lệ, sai cú pháp hoặc chưa được hỗ trợ. |
| [Rule Repository](repository.py) | Lưu rule theo SID và lập chỉ mục theo giao thức, cổng và chiều so khớp. |
| [Rule Matcher](matcher.py) | Kiểm tra header, ngữ cảnh flow, cờ TCP, độ dài và nội dung ở payload hoặc dữ liệu đã giải mã. |
| [Rule Evaluation Engine](evaluator.py) | Chọn rule ứng viên, bỏ qua event không hợp lệ và thống kê kết quả đánh giá. |
| [Detection Event Generator](detection.py) | Ghi SID, revision, thông tin kết nối, giao thức và chi tiết so khớp vào Detection Event. |

```text
File .rules -> Loader -> Parser -> Rule Repository
Event + Flow Context -> Evaluation Engine -> Rule Matcher -> Detection Event
```

CLI bật Core Engine bằng `--rules`. Dùng `--detections-only` để xuất Detection Event, hoặc thêm `--alert-config` để chuyển chúng sang Alert Manager. [README chính](../../README.md) có các lệnh chạy và ví dụ rule.

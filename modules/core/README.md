# Pipeline xử lý packet

Hàm [parse_packet](pipeline.py) nhận packet từ lớp Capture và trả về một `NormalizedIDSEvent`.

1. Đọc timestamp, phân tích IPv4 cùng TCP hoặc UDP và nhận diện HTTP, DNS hoặc SMTP.
2. Phân tích dữ liệu ứng dụng và chạy các bộ giải mã tương ứng.
3. Chuẩn hóa dữ liệu, kiểm tra trường và gắn lý do cho event thiếu hoặc sai dữ liệu.
4. Bổ sung thông tin kết nối, hướng và trạng thái TCP khi có Flow Tracker.

`status` phản ánh kết quả parser với các giá trị `OK`, `UNKNOWN` và `ERROR`. `preprocess_status` phản ánh chất lượng dữ liệu với các giá trị `valid`, `partial` và `invalid`. [CLI](../../main.py) áp dụng các cờ `--skip-*` trước khi xuất event hoặc đưa event vào Core Engine.

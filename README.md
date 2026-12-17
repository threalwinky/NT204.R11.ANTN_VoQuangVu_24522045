# NT204.R11.ANTN

Bài tập xây dựng hệ thống IDS từ Packet Capture & Parser đến Core Engine, Alert và Report.

## Yêu cầu và cài đặt package

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Sử dụng

Live capture từ network interface:

```bash
python main.py --interface eth0
python main.py --interface wlan0
```

Đọc packet từ file PCAP:

```bash
python main.py --pcap files/input/test1.pcap
```

Mặc định chương trình in output ra stdout, để in ra file:

```
python main.py --interface eth0 --output file
```


## Pipeline

```
Raw Packet -> Network Parser -> Transport Parser -> Application Protocol Detector -> Application Protocol Parser -> Normalized IDS Event
```

Protocol hỗ trợ: IPv4, TCP, UDP, HTTP, DNS, SMTP. Packet ngoài danh sách này được đánh dấu `status` là `UNKNOWN`

## Bài tập 4 · Alert và Report

Chạy Core Engine trên PCAP và lưu cảnh báo vào SQLite:

```bash
python main.py --pcap files/input/test1.pcap --rules rules/local.rules \
  --detections-only --alert-config config/bt4.json
```

Xuất từng nhóm cảnh báo ra console hoặc file:

```bash
python main.py alerts --config config/bt4.json
python main.py alerts --config config/bt4.json --severity HIGH --output alerts.txt
```

Sinh báo cáo từ SQLite. Chọn khoảng thời gian tương ứng với thời điểm ghi packet trong PCAP:

```bash
python main.py report --config config/bt4.json \
  --from 2004-09-02 --to 2004-09-03 --format text

python main.py report --config config/bt4.json \
  --from 2004-09-02 --to 2004-09-03 --format json --output report.json
```

Trong `config/bt4.json`, mục `severity` đặt ánh xạ priority, severity mặc định và ngưỡng tối thiểu. Mục `filter.suppressed_sids` liệt kê SID cần bỏ qua. Mục `aggregation` bật hoặc tắt gom nhóm và đặt cửa sổ tính bằng giây. Mục `storage` chọn đường dẫn SQLite tương đối với file cấu hình. Mục `report.top_n` đặt số mục hiển thị trong mỗi bảng xếp hạng.

Alert được gom theo SID, IP nguồn và IP đích. Cửa sổ tính từ `first_seen` và kết thúc tại `first_seen + window_seconds`. Event đúng thời điểm kết thúc cửa sổ mở nhóm mới. Mỗi lần chạy capture ghi thêm cảnh báo vào cùng kho SQLite đã cấu hình.

`--from` và `--to` nhận ngày hoặc timestamp ISO 8601. Giá trị thiếu múi giờ được đọc là UTC. Báo cáo chọn nhóm theo `from ≤ first_seen < to`. `total_alerts` đếm số nhóm, còn `total_count` cộng số event đã gom trong các nhóm đó. Phân bố severity, giao thức, Top-N và thống kê theo giờ đều đếm nhóm cảnh báo; mỗi nhóm được tính vào giờ UTC của `first_seen`.

Các ca TC01–TC14 và kết quả BT4 nằm trong `TEST/BT3`:

```bash
python -m pytest -v TEST/BT3/test_bt4_tc*.py
```

### Sử dụng AI trong BT4

Công cụ OpenAI ChatGPT (Codex) được dùng để đối chiếu đề, lập kế hoạch và triển khai Alert Manager, SQLite repository, Report Generator, cấu hình, CLI và TC01–TC14. Phạm vi mã nguồn gồm `modules/alert/`, `modules/report/`, phần tích hợp BT4 trong `main.py`, `config/bt4.json` và các file kiểm thử BT4 trong `TEST/BT3/`. Codex cũng dùng pytest để chạy kiểm thử và ghi kết quả cho từng ca.

## Kiểm thử

```bash
python -m pytest -v
```

![alt text](images/image.png)

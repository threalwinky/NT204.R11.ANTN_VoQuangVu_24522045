# Hệ thống IDS dựa trên chữ ký · NT204.R11.ANTN

Đồ án môn **Hệ thống phát hiện và ngăn chặn xâm nhập**. Chương trình đọc packet từ file PCAP hoặc card mạng, chuẩn hóa dữ liệu, theo dõi flow và phát hiện sự kiện theo rule cú pháp Snort. Detection Event có thể được lọc, gom thành cảnh báo, lưu vào SQLite và tổng hợp thành báo cáo text hoặc JSON.

## Kiến trúc

```mermaid
flowchart TD
    PACKETS["File PCAP hoặc card mạng"] --> PARSE["Capture và Parser"]
    PARSE --> PRE["Decoder và Preprocessor"]
    PRE --> FLOW["Flow Tracker"]
    FLOW --> ENGINE["Core Engine"]
    RULES["File .rules"] --> INDEX["Rule Loader, Parser và Repository"]
    INDEX --> ENGINE
    ENGINE --> DET["Detection Event"]
    FLOW --> LOG["Console hoặc JSONL"]
    DET --> LOG
    DET --> ALERT["Alert Manager"]
    ALERT --> DB[("SQLite")]
    DB --> EXPORT["Truy vấn alert"]
    DB --> REPORT["Báo cáo text hoặc JSON"]
```

| Thành phần | Mã nguồn | Trách nhiệm |
| --- | --- | --- |
| Capture & Parser | [Capture](modules/capture), [Pipeline](modules/core/pipeline.py), [Parser](modules/parsers) | Đọc packet bằng Scapy. Phân tích IPv4, TCP/UDP và nhận diện, phân tích HTTP/DNS/SMTP. |
| Decoder & Preprocessor | [Decoder](modules/decoder), [Preprocessor](modules/preprocessor), [Event](modules/models/event.py) | Giải mã URI và form HTTP, HTML entities và MIME SMTP. Chuẩn hóa trường dữ liệu và phân loại event thành `valid`, `partial` hoặc `invalid`. |
| Flow Tracker | [Tracker](modules/tracker) | Theo dõi flow hai chiều, trạng thái TCP, số packet và byte. Xử lý flow hết thời gian chờ và tổng kết flow khi đọc xong PCAP nếu được bật. |
| Core Engine | [Engine](modules/engine) | Nạp và kiểm tra rule, lập chỉ mục theo giao thức và cổng, so khớp event cùng ngữ cảnh flow. Mỗi rule khớp phát một Detection Event riêng. |
| Alert Manager & Repository | [Alert](modules/alert) | Kiểm tra Detection Event, ánh xạ severity, lọc theo cấu hình, gom event trùng và lưu cảnh báo vào SQLite. |
| Report & Output | [Report](modules/report), [Logger](modules/logger) | Xuất event/flow dạng JSONL, truy vấn cảnh báo đã lưu và tạo báo cáo theo thời gian. |

`main.py` là điểm vào của chương trình. `--rules` bật phát hiện theo chữ ký. `--alert-config` bật lưu cảnh báo từ Detection Event. Hai lệnh `alerts` và `report` sử dụng lại dữ liệu đã lưu trong SQLite.

Parser DNS giữ câu trả lời đầu tiên trong `application_data.answer`. Với bản ghi MX, `data` là tên máy chủ thư và `preference` là độ ưu tiên. Khi một kết nối TCP đã đóng hoặc reset và một SYN mới dùng lại cùng cặp IP/cổng, Flow Tracker kết thúc flow cũ và cấp `flow_id` mới.

## Cài đặt

Dùng Python 3.10 trở lên. Chạy các lệnh từ thư mục gốc của repo.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

## Sử dụng

### Thu thập packet và chạy rule

```bash
# Đọc PCAP và in event ra console
python main.py --pcap files/input/test1.pcap

# Thu thập từ card mạng và ghi JSONL
python main.py --interface eth0 --output file

# Chạy bộ rule mẫu và lưu cảnh báo từ Detection Event
python main.py --pcap files/input/test1.pcap --rules rules/local.rules \
  --alert-config config/bt4.json --detections-only
```

Thay `eth0` bằng interface cần giám sát. Live capture cần quyền bắt packet trên interface đó. Lệnh capture xuất mỗi bản ghi JSON trên một dòng ở stdout khi dùng `--output live`. Thông báo tiến độ, cảnh báo và thống kê của CLI đi qua stderr.

| Tham số | Tác dụng |
| --- | --- |
| `--pcap FILE` hoặc `--interface IFACE` | Chọn một nguồn packet. |
| `--output live` hoặc `--output file` | In event ra console hoặc ghi vào `files/output/event_<datetime>.jsonl`. Mặc định là `live`. |
| `--skip-partial`, `--skip-invalid`, `--skip-unknown` | Bỏ qua event có trạng thái tương ứng khi xuất và đánh giá rule. |
| `--tcp-timeout SECONDS`, `--udp-timeout SECONDS` | Đặt thời gian hết hạn flow không hoạt động. Mặc định lần lượt là 300 và 60 giây. |
| `--emit-flow-summaries` | Xuất các flow còn mở khi đọc xong PCAP ở chế độ xuất packet event. |
| `--rules FILE [FILE ...]` | Nạp một hoặc nhiều file rule. |
| `--disable-rule-file FILE`, `--disable-rule FILE:LINE` | Tắt một file rule hoặc một rule theo vị trí trong file. |
| `--detections-only` | Giới hạn luồng đầu ra ở Detection Event. Dùng cùng `--rules`. |
| `--alert-config FILE` | Áp dụng cấu hình cảnh báo và lưu alert vào SQLite. Dùng cùng `--rules`. |

### Truy vấn đầu ra

Các mốc thời gian dưới đây ứng với file `files/input/test1.pcap`. Khi dùng PCAP khác, chọn khoảng thời gian theo timestamp của packet trong file đó.

```bash
# Xem cảnh báo đã lưu, chỉ lấy mức HIGH
python main.py alerts --config config/bt4.json --severity HIGH

# In báo cáo text ra console
python main.py report --config config/bt4.json \
  --from 2004-09-02 --to 2004-09-03 --format text

# Ghi báo cáo JSON ra file
python main.py report --config config/bt4.json \
  --from 2004-09-02 --to 2004-09-03 --format json --output report.json
```

Lệnh `alerts` hỗ trợ `--from`, `--to`, `--severity`, `--sid`, `--src-ip` và `--dst-ip`. Lệnh `report` yêu cầu cả `--from` và `--to`. Cả hai lệnh mặc định in ra console và nhận `--output FILE` để ghi vào file. Xem toàn bộ tùy chọn bằng `python main.py --help`, `python main.py alerts --help` và `python main.py report --help`.

## Cấu hình và rule

Bộ rule mẫu nằm tại [rules/local.rules](rules/local.rules). Rule dưới đây ghi nhận HTTP GET trên cổng 80.

```text
alert tcp any any -> any 80 (msg:"HTTP GET observed"; sid:1000001; rev:1; content:"GET "; nocase; classtype:web-application-attack; priority:2;)
```

Rule hỗ trợ action `alert`, giao thức `tcp` và `udp`, chiều `->` hoặc `<>`, IPv4/CIDR và cổng đơn hoặc khoảng cổng. Các trường `msg`, `sid` và `rev` là bắt buộc. Điều kiện so khớp gồm `content`, `nocase`, `offset`, `depth`, `distance`, `within`, `flow`, `flags` và `dsize`. Rule sai cú pháp hoặc dùng tùy chọn chưa được hỗ trợ sẽ được báo và bỏ qua khi nạp.

| Mục trong [config/bt4.json](config/bt4.json) | Tác dụng |
| --- | --- |
| `severity.priority_mapping`, `severity.default` | Ánh xạ priority của rule sang severity và đặt mức mặc định khi thiếu priority hoặc không tìm thấy ánh xạ. |
| `severity.minimum`, `filter.suppressed_sids` | Đặt ngưỡng severity và danh sách SID được bỏ qua trước khi ghi kho cảnh báo. |
| `aggregation.enabled`, `aggregation.window_seconds` | Bật gom nhóm và đặt cửa sổ theo giây. |
| `storage.type`, `storage.path` | Chọn SQLite và đường dẫn kho cảnh báo tính tương đối từ file cấu hình. |
| `report.top_n` | Đặt số mục tối đa trong mỗi bảng xếp hạng. |

Cấu hình mẫu gom event cùng `(sid, src_ip, dst_ip)` trong 60 giây tính từ `first_seen` bằng timestamp của packet. Mỗi event được gom sẽ cập nhật `last_seen` và `count`. Event đúng thời điểm kết thúc cửa sổ bắt đầu một nhóm mới. Dùng cùng đường dẫn SQLite qua nhiều lần chạy để tích lũy cảnh báo trong một kho.

## Dữ liệu đầu ra

| Dữ liệu | Nội dung |
| --- | --- |
| **Normalized IDS Event** | Một packet đã xử lý, gồm timestamp, địa chỉ, cổng, giao thức ứng dụng, `payload_base64`, trạng thái phân tích và ngữ cảnh flow nếu có. |
| **Flow record** | Bản ghi `flow_expired` hoặc `flow_summary` có thời gian, trạng thái TCP, số packet và số byte payload theo mỗi chiều. `end_reason` có thể là `idle_timeout`, `tcp_tuple_reused` hoặc `capture_end`. |
| **Detection Event** | Bản ghi `record_type: detection` ghi SID, message, priority, thông tin flow và kết quả so khớp. |
| **Alert** | Bản ghi lưu trong SQLite có `alert_id`, severity, SID, IP, giao thức, `first_seen`, `last_seen` và `count`. |
| **Report** | Tổng số nhóm alert, tổng `count`, phân bố severity, Top-N SID/classtype/IP, thống kê giao thức và theo giờ UTC. |

`--from` và `--to` nhận ngày hoặc timestamp ISO 8601. Nếu thiếu múi giờ, giá trị được hiểu là UTC. Báo cáo chọn nhóm theo `from ≤ first_seen < to`. `total_alerts` đếm số nhóm được chọn, `total_count` cộng số Detection Event trong các nhóm đó. Thống kê theo giờ xếp nhóm vào giờ UTC của `first_seen`. Các thống kê phân bố và Top-N đếm theo nhóm alert. Nếu khoảng thời gian chưa có cảnh báo, báo cáo trả số 0 và các bảng rỗng.

## Cấu trúc dự án

```text
main.py         CLI và điều phối pipeline
modules/        Capture, parser, decoder, flow, engine, alert, report và logger
rules/          Rule mẫu theo cú pháp Snort
config/         Cấu hình cảnh báo và báo cáo
files/input/    PCAP mẫu
files/output/   Log JSONL và kho cảnh báo theo cấu hình mẫu
TEST/           Mã kiểm thử và kết quả từng nhóm chức năng
```

## Kiểm thử

```bash
# Toàn bộ dự án
python -m pytest -v

# Decoder, preprocessor và flow tracker
python -m pytest -v TEST/test_decoder TEST/test_preprocessor TEST/test_tracker

# Core Engine, Alert và Report
python -m pytest -v TEST/BT3
```

| Nhóm | Vị trí |
| --- | --- |
| Capture, parser, pipeline và JSONL | [PCAP](TEST/test_pcap_reader), [Parser](TEST/test_parsers), [Pipeline](TEST/test_pipeline), [Logger](TEST/test_logger) |
| Decode, chuẩn hóa event và flow | [Decoder](TEST/test_decoder), [Preprocessor](TEST/test_preprocessor), [Flow Tracker](TEST/test_tracker) |
| Rule Loader, Rule Parser, so khớp và Detection Event | [TEST/BT3](TEST/BT3), các file `test_t*.py` và `T*_result.txt` |
| Alert Manager, SQLite và báo cáo | [TEST/BT3](TEST/BT3), các file `test_bt4_tc*.py` và `BT4_TC*_result.txt` |

## Sử dụng AI

OpenAI ChatGPT (Codex) hỗ trợ đối chiếu yêu cầu, rà soát và kiểm thử toàn bộ dự án, viết tài liệu và chỉnh sửa mã cho parser DNS, Flow Tracker, Alert, Report và CLI.

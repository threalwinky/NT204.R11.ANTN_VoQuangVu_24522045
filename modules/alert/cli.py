import argparse
import sqlite3
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path

from .config import load_bt4_config
from .formatting import format_alerts
from .models import SEVERITIES
from .repository import AlertRepository


def parse_time(value: str) -> float:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).timestamp()
    except (OverflowError, ValueError) as error:
        raise argparse.ArgumentTypeError("expected an ISO 8601 date or timestamp") from error


def positive_sid(value: str) -> int:
    try:
        sid = int(value)
        if 0 < sid < 2**63:
            return sid
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("expected a positive 64-bit SID")


def parse_ip(value: str) -> str:
    try:
        return str(ip_address(value))
    except ValueError as error:
        raise argparse.ArgumentTypeError("expected a valid IP address") from error


def add_storage_options(parser: argparse.ArgumentParser, *, period_required: bool) -> None:
    parser.add_argument("--config", required=True, type=Path, metavar="FILE")
    parser.add_argument("--from", dest="start", type=parse_time, required=period_required)
    parser.add_argument("--to", dest="end", type=parse_time, required=period_required)
    parser.add_argument("--output", type=Path, metavar="FILE", help="Write to a file instead of stdout")


def check_period(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    if args.start is not None and args.end is not None and args.start >= args.end:
        parser.error("--from must be earlier than --to")


def write_output(text: str, path: Path | None, *, protected: tuple[Path, ...]) -> None:
    if path is None:
        print(text, end="")
        return
    if path.resolve() in {item.resolve() for item in protected}:
        raise ValueError("output path must differ from the configuration and database paths")
    path.write_text(text, encoding="utf-8")


def run_alerts_command(argv: list[str]) -> None:
    parser = argparse.ArgumentParser(prog="main.py alerts", description="Export stored IDS alerts")
    add_storage_options(parser, period_required=False)
    parser.add_argument("--severity", choices=SEVERITIES)
    parser.add_argument("--sid", type=positive_sid)
    parser.add_argument("--src-ip", type=parse_ip)
    parser.add_argument("--dst-ip", type=parse_ip)
    args = parser.parse_args(argv)
    check_period(parser, args)

    try:
        config = load_bt4_config(args.config)
        with AlertRepository(config.storage_path, read_only=True) as repository:
            alerts = repository.query(
                start=args.start, end=args.end, severity=args.severity, sid=args.sid,
                src_ip=args.src_ip, dst_ip=args.dst_ip,
            )
        write_output(
            format_alerts(alerts), args.output, protected=(args.config, config.storage_path),
        )
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.error(str(error))

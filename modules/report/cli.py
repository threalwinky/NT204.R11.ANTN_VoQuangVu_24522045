import argparse
import sqlite3

from ..alert.cli import add_storage_options, check_period, write_output
from ..alert.config import load_bt4_config
from ..alert.repository import AlertRepository
from .formatting import format_json, format_text
from .generator import ReportGenerator


def run_report_command(argv: list[str]) -> None:
    parser = argparse.ArgumentParser(prog="main.py report", description="Summarize stored IDS alerts")
    add_storage_options(parser, period_required=True)
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args(argv)
    check_period(parser, args)

    try:
        config = load_bt4_config(args.config)
        with AlertRepository(config.storage_path, read_only=True) as repository:
            report = ReportGenerator(repository, top_n=config.top_n).generate(args.start, args.end)
        text = format_json(report) if args.format == "json" else format_text(report)
        write_output(text, args.output, protected=(args.config, config.storage_path))
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.error(str(error))

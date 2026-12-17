import json
from dataclasses import dataclass
from pathlib import Path

from .manager import AlertManager, positive_window


@dataclass(frozen=True, slots=True)
class BT4Config:
    storage_path: Path
    alert_manager: AlertManager
    top_n: int


def config_section(config: dict, name: str) -> dict:
    section = config.get(name, {})
    if not isinstance(section, dict):
        raise ValueError(f"{name} configuration must be an object")
    return section


def load_bt4_config(path: str | Path) -> BT4Config:
    path = Path(path)
    with path.open(encoding="utf-8") as stream:
        config = json.load(stream)
    if not isinstance(config, dict):
        raise ValueError("BT4 configuration must be an object")

    severity = config_section(config, "severity")
    raw_priorities = severity.get("priority_mapping")
    priorities = None
    if raw_priorities is not None:
        if not isinstance(raw_priorities, dict):
            raise ValueError("severity.priority_mapping must be an object")
        priorities = {}
        for key, value in raw_priorities.items():
            if not key.isascii() or not key.isdecimal():
                raise ValueError("severity.priority_mapping keys must be positive integers")
            priority = int(key)
            if priority in priorities:
                raise ValueError("severity.priority_mapping contains a duplicate priority")
            priorities[priority] = value

    suppressed_sids = config_section(config, "filter").get("suppressed_sids", [])
    if not isinstance(suppressed_sids, list):
        raise ValueError("filter.suppressed_sids must be an array")

    aggregation = config_section(config, "aggregation")
    enabled = aggregation.get("enabled", True)
    if type(enabled) is not bool:
        raise ValueError("aggregation.enabled must be a boolean")
    window = positive_window(aggregation.get("window_seconds", 60))

    storage = config_section(config, "storage")
    if storage.get("type", "sqlite") != "sqlite":
        raise ValueError("storage.type must be sqlite")
    storage_name = storage.get("path")
    if not isinstance(storage_name, str) or not storage_name.strip():
        raise ValueError("storage.path must be a nonempty path")
    top_n = config_section(config, "report").get("top_n", 10)
    if type(top_n) is not int or top_n < 1:
        raise ValueError("report.top_n must be a positive integer")

    return BT4Config(
        storage_path=path.parent / storage_name,
        alert_manager=AlertManager(
            priorities,
            default_severity=severity.get("default", "LOW"),
            minimum_severity=severity.get("minimum", "LOW"),
            suppressed_sids=suppressed_sids,
            aggregation_window=window if enabled else None,
        ),
        top_n=top_n,
    )

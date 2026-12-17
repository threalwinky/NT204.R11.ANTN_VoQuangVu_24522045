import sqlite3
from dataclasses import astuple, fields, replace
from pathlib import Path

from .models import Alert


_COLUMNS = ", ".join(field.name for field in fields(Alert))
_PLACEHOLDERS = ", ".join("?" for _ in fields(Alert))
_SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    timestamp REAL NOT NULL,
    sid INTEGER NOT NULL,
    message TEXT NOT NULL,
    severity TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    protocol TEXT NOT NULL,
    application_protocol TEXT,
    flow_id TEXT,
    classtype TEXT,
    priority INTEGER,
    src_port INTEGER,
    dst_port INTEGER,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    count INTEGER NOT NULL CHECK (count >= 1)
);
CREATE INDEX IF NOT EXISTS alerts_first_seen ON alerts (first_seen);
CREATE INDEX IF NOT EXISTS alerts_aggregation
    ON alerts (sid, src_ip, dst_ip, first_seen);
"""


class AlertRepository:
    def __init__(self, path: str | Path, *, read_only: bool = False) -> None:
        self.path = Path(path)
        self.read_only = read_only
        self._connection: sqlite3.Connection | None = None

    def __enter__(self):
        existing_database = self.path.exists()
        if self.read_only and existing_database:
            connection = sqlite3.connect(f"{self.path.resolve().as_uri()}?mode=ro", uri=True)
        elif self.read_only:
            # An alert database that has never been created contains zero alerts.
            connection = sqlite3.connect(":memory:")
        else:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            connection = sqlite3.connect(self.path)

        try:
            connection.row_factory = sqlite3.Row
            if not self.read_only or not existing_database:
                connection.executescript(_SCHEMA)
        except sqlite3.Error:
            connection.close()
            raise

        self._connection = connection
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        if self._connection is not None:
            self._connection.close()
            self._connection = None

    @property
    def connection(self) -> sqlite3.Connection:
        if self._connection is None:
            raise RuntimeError("alert repository is closed")
        return self._connection

    def save(self, alert: Alert, *, aggregation_window: float | None = None) -> Alert:
        if self.read_only:
            raise RuntimeError("alert repository is read-only")

        connection = self.connection
        with connection:
            if aggregation_window is not None:
                # Serialize the lookup and update across concurrent writers.
                connection.execute("BEGIN IMMEDIATE")
                row = connection.execute(
                    """
                    SELECT * FROM alerts
                    WHERE sid = ? AND src_ip = ? AND dst_ip = ?
                        AND first_seen <= ? AND ? < first_seen + ?
                    ORDER BY first_seen DESC, alert_id DESC LIMIT 1
                    """,
                    (
                        alert.sid, alert.src_ip, alert.dst_ip, alert.timestamp,
                        alert.timestamp, aggregation_window,
                    ),
                ).fetchone()
                if row is not None:
                    existing = Alert(**row)
                    updated = replace(
                        existing,
                        last_seen=max(existing.last_seen, alert.timestamp),
                        count=existing.count + 1,
                    )
                    connection.execute(
                        "UPDATE alerts SET last_seen = ?, count = ? WHERE alert_id = ?",
                        (updated.last_seen, updated.count, updated.alert_id),
                    )
                    return updated
            connection.execute(
                f"INSERT INTO alerts ({_COLUMNS}) VALUES ({_PLACEHOLDERS})",
                astuple(alert),
            )
        return alert

    def get(self, alert_id: str) -> Alert | None:
        row = self.connection.execute(
            "SELECT * FROM alerts WHERE alert_id = ?", (alert_id,),
        ).fetchone()
        return Alert(**row) if row is not None else None

    def query(
        self,
        *,
        start: float | None = None,
        end: float | None = None,
        severity: str | None = None,
        sid: int | None = None,
        src_ip: str | None = None,
        dst_ip: str | None = None,
    ) -> list[Alert]:
        filters = (
            ("first_seen >= ?", start),
            ("first_seen < ?", end),
            ("severity = ?", severity),
            ("sid = ?", sid),
            ("src_ip = ?", src_ip),
            ("dst_ip = ?", dst_ip),
        )
        clauses = [clause for clause, value in filters if value is not None]
        parameters = [value for _, value in filters if value is not None]
        statement = "SELECT * FROM alerts"
        if clauses:
            statement += " WHERE " + " AND ".join(clauses)
        statement += " ORDER BY first_seen, alert_id"
        return [Alert(**row) for row in self.connection.execute(statement, parameters)]

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List

import pytest

from zyrial_knowledge import apple_calendar_source
from zyrial_knowledge.apple_calendar_source import (
    CONFIG_SCHEMA,
    iter_apple_calendar,
)


def _create_calendar_database(path: Path) -> None:
    connection = sqlite3.connect(str(path))
    try:
        connection.executescript(
            "CREATE TABLE Calendar (ROWID INTEGER PRIMARY KEY, title TEXT);"
            "CREATE TABLE Location ("
            "ROWID INTEGER PRIMARY KEY, title TEXT, address TEXT);"
            "CREATE TABLE CalendarItem ("
            "ROWID INTEGER PRIMARY KEY, UUID TEXT, summary TEXT, "
            "description TEXT, start_date REAL, end_date REAL, "
            "creation_date REAL, last_modified REAL, calendar_id INTEGER, "
            "location_id INTEGER, all_day INTEGER, status TEXT);"
        )
        connection.execute("INSERT INTO Calendar VALUES (1, 'Arbeit')")
        connection.execute(
            "INSERT INTO Location VALUES "
            "(2, 'Büro', 'api_key=abcdefghijklmnop')"
        )
        connection.execute(
            "INSERT INTO CalendarItem VALUES "
            "(10, 'event-10', 'Beratung', 'Kundentermin', 0, 3600, 0, 60, "
            "1, 2, 0, 'confirmed')"
        )
        connection.commit()
    finally:
        connection.close()


def _create_event_variant(path: Path) -> None:
    connection = sqlite3.connect(str(path))
    try:
        connection.executescript(
            "CREATE TABLE calendars (id INTEGER PRIMARY KEY, name TEXT);"
            "CREATE TABLE Event ("
            "id INTEGER PRIMARY KEY, identifier TEXT, title TEXT, notes TEXT, "
            "start TEXT, end TEXT, calendar INTEGER, is_all_day INTEGER);"
        )
        connection.execute("INSERT INTO calendars VALUES (3, 'Privat')")
        connection.execute(
            "INSERT INTO Event VALUES "
            "(4, 'event-4', 'Geburtstag', 'Kuchen', "
            "'2026-07-26T12:00:00Z', '2026-07-26T13:00:00Z', 3, 1)"
        )
        connection.commit()
    finally:
        connection.close()


def test_calendar_modern_schema_is_read_only_redacted_and_provenanced(
    tmp_path: Path,
) -> None:
    database = tmp_path / "Calendar.sqlitedb"
    _create_calendar_database(database)
    before = database.read_bytes()

    first = list(iter_apple_calendar({"path": str(database)}))
    second = list(iter_apple_calendar({"path": str(database)}))

    assert database.read_bytes() == before
    assert len(first) == 1
    assert first[0].source_uri == second[0].source_uri
    event = first[0]
    assert event.source_type == "apple_calendar"
    assert event.source_uri.startswith("apple-calendar://")
    assert event.title == "Beratung"
    assert "Calendar: Arbeit" in event.content
    assert "Location: Büro" in event.content
    assert "abcdefghijklmnop" not in event.content
    assert "[REDACTED_SECRET]" in event.content
    assert event.metadata["event_start"] == 978307200.0
    assert event.metadata["event_end"] == 978310800.0
    assert event.created_at == 978307200.0
    assert event.modified_at == 978307260.0
    assert event.session_id == "2001-01-01"
    assert event.metadata["read_mode"] == "snapshot"
    assert str(database) not in event.source_uri
    assert str(database) not in json.dumps(event.metadata)
    assert set(event.metadata["provenance"]) == {
        "platform",
        "application",
        "database",
        "record",
    }


def test_calendar_tolerates_event_variant_and_iso_timestamps(
    tmp_path: Path,
) -> None:
    database = tmp_path / "variant.sqlite"
    _create_event_variant(database)

    documents = list(
        iter_apple_calendar(
            {
                "apple_calendar": {
                    "path": str(database),
                    "snapshot": False,
                    "max_records": 10,
                }
            }
        )
    )

    assert len(documents) == 1
    event = documents[0]
    assert event.title == "Geburtstag"
    assert event.metadata["calendar"] == "Privat"
    assert event.metadata["all_day"] is True
    assert event.metadata["read_mode"] == "immutable"
    assert event.session_id == "2026-07-26"
    assert event.metadata["event_start"] == 1785067200.0
    assert event.metadata["event_end"] == 1785070800.0


def test_calendar_hard_limit_and_unknown_schema_fail_closed(
    tmp_path: Path,
) -> None:
    database = tmp_path / "many.sqlite"
    _create_event_variant(database)
    connection = sqlite3.connect(str(database))
    connection.execute(
        "INSERT INTO Event VALUES "
        "(5, 'event-5', 'Zweiter Termin', NULL, "
        "'2026-07-27T12:00:00Z', NULL, 3, 0)"
    )
    connection.commit()
    connection.close()
    diagnostics: List[Dict[str, Any]] = []

    documents = list(
        iter_apple_calendar(
            {"path": str(database), "max_records": 1}, diagnostics
        )
    )

    assert len(documents) == 1
    assert documents[0].metadata["source_truncated"] is True
    assert diagnostics[-1]["code"] == "record_limit_reached"
    unknown = tmp_path / "unknown.sqlite"
    connection = sqlite3.connect(str(unknown))
    connection.execute("CREATE TABLE confidential (value TEXT)")
    connection.commit()
    connection.close()
    diagnostics = []
    assert list(iter_apple_calendar({"path": str(unknown)}, diagnostics)) == []
    assert diagnostics[-1]["code"] == "unsupported_schema"


def test_calendar_tcc_is_sanitized_and_config_schema_is_explicit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database = tmp_path / "calendar.sqlite"
    _create_event_variant(database)

    @contextmanager
    def denied(_path: Path, _snapshot: bool) -> Iterator[Any]:
        raise PermissionError("TCC /private/path refresh_token=secret-value")
        yield

    monkeypatch.setattr(apple_calendar_source, "_open_readonly_database", denied)
    diagnostics: List[Dict[str, Any]] = []
    assert list(iter_apple_calendar({"path": str(database)}, diagnostics)) == []
    assert diagnostics == [
        {
            "source": "apple_calendar",
            "status": "unavailable",
            "code": "access_denied",
        }
    ]
    assert str(database) not in json.dumps(diagnostics)
    assert CONFIG_SCHEMA["required"] == ["path"]
    assert CONFIG_SCHEMA["properties"]["snapshot"]["default"] is True

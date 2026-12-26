"""Read-only Apple Calendar SQLite adapter with bounded event extraction."""

import datetime
import hashlib
import sqlite3
from typing import Any, Dict, Iterator, List, Optional

from .apple_notes_source import (
    _append_diagnostic,
    _bool_setting,
    _choose,
    _clean_text,
    _database_path,
    _open_readonly_database,
    _positive_integer,
    _quote_identifier,
    _read_error_code,
    _settings,
    _source_uri,
    _table_columns,
    _tables,
    _timestamp,
)
from .models import Document


CONFIG_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "path": {"type": "string"},
        "snapshot": {"type": "boolean", "default": True},
        "max_records": {
            "type": "integer",
            "minimum": 1,
            "maximum": 250000,
            "default": 50000,
        },
        "max_text_chars": {
            "type": "integer",
            "minimum": 256,
            "maximum": 100000,
            "default": 20000,
        },
    },
    "required": ["path"],
    "additionalProperties": False,
}


def _event_schema(
    connection: sqlite3.Connection,
) -> Optional[Dict[str, Optional[str]]]:
    tables = _tables(connection)
    table = _choose(
        tables, ("CalendarItem", "Event", "events", "ZEKCALENDARITEM")
    )
    if table is None:
        return None
    columns = _table_columns(connection, table)
    result: Dict[str, Optional[str]] = {
        "table": table,
        "id": _choose(columns, ("ROWID", "Z_PK", "id")),
        "stable_id": _choose(
            columns,
            (
                "UUID",
                "external_id",
                "unique_identifier",
                "ZUNIQUEIDENTIFIER",
                "identifier",
            ),
        ),
        "title": _choose(
            columns, ("summary", "title", "subject", "ZTITLE", "ZSUMMARY")
        ),
        "description": _choose(
            columns,
            ("description", "notes", "note", "ZNOTES", "ZDESCRIPTION"),
        ),
        "start": _choose(
            columns,
            ("start_date", "start", "start_at", "ZSTARTDATE", "startDate"),
        ),
        "end": _choose(
            columns, ("end_date", "end", "end_at", "ZENDDATE", "endDate")
        ),
        "created": _choose(
            columns,
            ("creation_date", "created_at", "created", "ZCREATIONDATE"),
        ),
        "modified": _choose(
            columns,
            (
                "last_modified",
                "modified_at",
                "modified",
                "ZMODIFICATIONDATE",
            ),
        ),
        "calendar_id": _choose(
            columns, ("calendar_id", "calendar", "ZCALENDAR")
        ),
        "location_id": _choose(
            columns, ("location_id", "location", "ZLOCATION")
        ),
        "all_day": _choose(columns, ("all_day", "is_all_day", "ZALLDAY")),
        "status": _choose(columns, ("status", "event_status", "ZSTATUS")),
    }
    if result["id"] is None or result["title"] is None or result["start"] is None:
        return None
    return result


def _lookup_schema(
    connection: sqlite3.Connection,
    table_candidates: tuple,
    title_candidates: tuple,
) -> Optional[Dict[str, str]]:
    tables = _tables(connection)
    table = _choose(tables, table_candidates)
    if table is None:
        return None
    columns = _table_columns(connection, table)
    record_id = _choose(columns, ("ROWID", "Z_PK", "id"))
    title = _choose(columns, title_candidates)
    if record_id is None or title is None:
        return None
    result = {"table": table, "id": record_id, "title": title}
    address = _choose(columns, ("address", "structured_address", "ZADDRESS"))
    if address:
        result["address"] = address
    return result


def _iso_day(timestamp: Optional[float]) -> str:
    if timestamp is None:
        return ""
    try:
        return datetime.datetime.fromtimestamp(
            timestamp, datetime.timezone.utc
        ).date().isoformat()
    except (OSError, OverflowError, ValueError):
        return ""


def iter_apple_calendar(
    config: Dict[str, Any],
    diagnostics: Optional[List[Dict[str, Any]]] = None,
) -> Iterator[Document]:
    """Yield bounded calendar events, or no data when access/schema is unsafe."""

    try:
        settings = _settings(config, "apple_calendar")
        path = _database_path(settings)
        snapshot = _bool_setting(settings, "snapshot", True)
        max_records = _positive_integer(
            settings, "max_records", 50000, 1, 250000
        )
        max_text_chars = _positive_integer(
            settings, "max_text_chars", 20000, 256, 100000
        )
    except ValueError:
        _append_diagnostic(
            diagnostics, "apple_calendar", "invalid_configuration"
        )
        return

    try:
        with _open_readonly_database(path, snapshot) as (
            connection,
            database_fingerprint,
            read_mode,
        ):
            schema = _event_schema(connection)
            if schema is None:
                _append_diagnostic(
                    diagnostics, "apple_calendar", "unsupported_schema"
                )
                return
            calendar_schema = _lookup_schema(
                connection,
                ("Calendar", "calendars", "ZEKCALENDAR"),
                ("title", "name", "summary", "ZTITLE"),
            )
            location_schema = _lookup_schema(
                connection,
                ("Location", "locations", "ZEKLOCATION"),
                ("title", "name", "ZTITLE"),
            )

            table = str(schema["table"])
            selected = [
                "e.%s AS record_id" % _quote_identifier(str(schema["id"]))
            ]
            for key in (
                "stable_id",
                "title",
                "description",
                "start",
                "end",
                "created",
                "modified",
                "calendar_id",
                "location_id",
                "all_day",
                "status",
            ):
                column = schema.get(key)
                if column:
                    selected.append(
                        "e.%s AS %s" % (_quote_identifier(str(column)), key)
                    )
                else:
                    selected.append("NULL AS %s" % key)
            joins: List[str] = []
            if calendar_schema and schema.get("calendar_id"):
                selected.append(
                    "c.%s AS calendar_title"
                    % _quote_identifier(calendar_schema["title"])
                )
                joins.append(
                    "LEFT JOIN %s AS c ON c.%s = e.%s"
                    % (
                        _quote_identifier(calendar_schema["table"]),
                        _quote_identifier(calendar_schema["id"]),
                        _quote_identifier(str(schema["calendar_id"])),
                    )
                )
            else:
                selected.append("NULL AS calendar_title")
            if location_schema and schema.get("location_id"):
                selected.append(
                    "l.%s AS location_title"
                    % _quote_identifier(location_schema["title"])
                )
                if location_schema.get("address"):
                    selected.append(
                        "l.%s AS location_address"
                        % _quote_identifier(location_schema["address"])
                    )
                else:
                    selected.append("NULL AS location_address")
                joins.append(
                    "LEFT JOIN %s AS l ON l.%s = e.%s"
                    % (
                        _quote_identifier(location_schema["table"]),
                        _quote_identifier(location_schema["id"]),
                        _quote_identifier(str(schema["location_id"])),
                    )
                )
            else:
                selected.extend(
                    ("NULL AS location_title", "NULL AS location_address")
                )

            query = "SELECT %s FROM %s AS e %s ORDER BY e.%s LIMIT ?" % (
                ", ".join(selected),
                _quote_identifier(table),
                " ".join(joins),
                _quote_identifier(str(schema["id"])),
            )
            rows = list(connection.execute(query, (max_records + 1,)))
            truncated = len(rows) > max_records
            rows = rows[:max_records]
            if truncated:
                _append_diagnostic(
                    diagnostics,
                    "apple_calendar",
                    "record_limit_reached",
                    max_records=max_records,
                )

            for row in rows:
                title, title_redactions = _clean_text(
                    row["title"] or "Untitled event", 1024
                )
                description, description_redactions = _clean_text(
                    row["description"], max_text_chars // 2
                )
                calendar_title, calendar_redactions = _clean_text(
                    row["calendar_title"], 1024
                )
                location_title, location_redactions = _clean_text(
                    row["location_title"], 1024
                )
                location_address, address_redactions = _clean_text(
                    row["location_address"], 2048
                )
                status, status_redactions = _clean_text(row["status"], 128)
                start = _timestamp(row["start"])
                end = _timestamp(row["end"])
                lines = ["Apple Calendar Event", "Title: %s" % title]
                if calendar_title:
                    lines.append("Calendar: %s" % calendar_title)
                if start is not None:
                    lines.append(
                        "Start (UTC): %s"
                        % datetime.datetime.fromtimestamp(
                            start, datetime.timezone.utc
                        ).isoformat()
                    )
                if end is not None:
                    lines.append(
                        "End (UTC): %s"
                        % datetime.datetime.fromtimestamp(
                            end, datetime.timezone.utc
                        ).isoformat()
                    )
                if location_title:
                    lines.append("Location: %s" % location_title)
                if location_address:
                    lines.append("Address: %s" % location_address)
                if status:
                    lines.append("Status: %s" % status)
                if description:
                    lines.append("Description: %s" % description)
                content, content_redactions = _clean_text(
                    "\n".join(lines), max_text_chars
                )
                identity = row["stable_id"] or row["record_id"]
                session_id = _iso_day(start)
                yield Document(
                    source_type="apple_calendar",
                    source_uri=_source_uri(
                        "apple-calendar", database_fingerprint, identity
                    ),
                    title=title,
                    content=content,
                    project="apple_calendar",
                    session_id=session_id,
                    created_at=_timestamp(row["created"]),
                    modified_at=_timestamp(row["modified"]),
                    metadata={
                        "adapter": "apple_calendar_sqlite",
                        "database_fingerprint": database_fingerprint,
                        "schema_table": table,
                        "read_mode": read_mode,
                        "calendar": calendar_title,
                        "all_day": bool(row["all_day"]),
                        "event_start": start,
                        "event_end": end,
                        "status": status,
                        "record_limit_applied": max_records,
                        "source_truncated": truncated,
                        "redactions": (
                            title_redactions
                            + description_redactions
                            + calendar_redactions
                            + location_redactions
                            + address_redactions
                            + status_redactions
                            + content_redactions
                        ),
                        "provenance": {
                            "platform": "macos",
                            "application": "Apple Calendar",
                            "database": database_fingerprint,
                            "record": hashlib.sha256(
                                str(identity).encode("utf-8", errors="replace")
                            ).hexdigest()[:20],
                        },
                    },
                )
    except (OSError, sqlite3.Error, ValueError) as error:
        _append_diagnostic(
            diagnostics, "apple_calendar", _read_error_code(error)
        )
        return

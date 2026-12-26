"""Read-only Apple Contacts SQLite adapter with tolerant schema detection."""

import hashlib
import sqlite3
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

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
            "maximum": 100000,
            "default": 25000,
        },
        "max_values_per_contact": {
            "type": "integer",
            "minimum": 1,
            "maximum": 100,
            "default": 20,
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


def _contact_schema(
    connection: sqlite3.Connection,
) -> Optional[Dict[str, Optional[str]]]:
    tables = _tables(connection)
    table = _choose(tables, ("ZABCDRECORD", "ABPerson", "Person", "contacts"))
    if table is None:
        return None
    columns = _table_columns(connection, table)
    result: Dict[str, Optional[str]] = {
        "table": table,
        "id": _choose(columns, ("Z_PK", "ROWID", "id")),
        "stable_id": _choose(
            columns,
            (
                "ZUNIQUEID",
                "ZIDENTIFIER",
                "GUID",
                "uuid",
                "unique_id",
                "identifier",
            ),
        ),
        "first_name": _choose(
            columns, ("ZFIRSTNAME", "First", "first_name", "firstname")
        ),
        "last_name": _choose(
            columns, ("ZLASTNAME", "Last", "last_name", "lastname")
        ),
        "organization": _choose(
            columns,
            ("ZORGANIZATION", "Organization", "organization", "company"),
        ),
        "nickname": _choose(columns, ("ZNICKNAME", "Nickname", "nickname")),
        "note": _choose(columns, ("ZNOTE", "Note", "note", "notes")),
        "created": _choose(
            columns, ("ZCREATIONDATE", "CreationDate", "created_at", "created")
        ),
        "modified": _choose(
            columns,
            ("ZMODIFICATIONDATE", "ModificationDate", "modified_at", "modified"),
        ),
    }
    if result["id"] is None or not any(
        result[key] for key in ("first_name", "last_name", "organization", "nickname")
    ):
        return None
    return result


def _value_schema(
    connection: sqlite3.Connection,
    table_candidates: Sequence[str],
    value_candidates: Sequence[str],
) -> Optional[Tuple[str, str, str]]:
    tables = _tables(connection)
    table = _choose(tables, table_candidates)
    if table is None:
        return None
    columns = _table_columns(connection, table)
    owner = _choose(
        columns,
        ("ZOWNER", "ZCONTACT", "ZRECORD", "person_id", "contact_id", "owner_id"),
    )
    value = _choose(columns, value_candidates)
    if owner is None or value is None:
        return None
    return table, owner, value


def _related_values(
    connection: sqlite3.Connection,
    schema: Optional[Tuple[str, str, str]],
    record_id: Any,
    limit: int,
    max_text_chars: int,
) -> Tuple[List[str], bool, int]:
    if schema is None:
        return [], False, 0
    table, owner, value = schema
    query = "SELECT %s FROM %s WHERE %s = ? ORDER BY %s LIMIT ?" % (
        _quote_identifier(value),
        _quote_identifier(table),
        _quote_identifier(owner),
        _quote_identifier(value),
    )
    rows = list(connection.execute(query, (record_id, limit + 1)))
    output: List[str] = []
    redactions = 0
    for row in rows[:limit]:
        cleaned, count = _clean_text(row[0], max_text_chars)
        redactions += count
        if cleaned and cleaned not in output:
            output.append(cleaned)
    return output, len(rows) > limit, redactions


def iter_apple_contacts(
    config: Dict[str, Any],
    diagnostics: Optional[List[Dict[str, Any]]] = None,
) -> Iterator[Document]:
    """Yield bounded contacts, failing closed for TCC and unknown schemas."""

    try:
        settings = _settings(config, "apple_contacts")
        path = _database_path(settings)
        snapshot = _bool_setting(settings, "snapshot", True)
        max_records = _positive_integer(
            settings, "max_records", 25000, 1, 100000
        )
        max_values = _positive_integer(
            settings, "max_values_per_contact", 20, 1, 100
        )
        max_text_chars = _positive_integer(
            settings, "max_text_chars", 20000, 256, 100000
        )
    except ValueError:
        _append_diagnostic(
            diagnostics, "apple_contacts", "invalid_configuration"
        )
        return

    try:
        with _open_readonly_database(path, snapshot) as (
            connection,
            database_fingerprint,
            read_mode,
        ):
            schema = _contact_schema(connection)
            if schema is None:
                _append_diagnostic(
                    diagnostics, "apple_contacts", "unsupported_schema"
                )
                return
            email_schema = _value_schema(
                connection,
                ("ZABCDEMAILADDRESS", "ABEmail", "Email", "emails"),
                ("ZADDRESS", "Address", "email", "value"),
            )
            phone_schema = _value_schema(
                connection,
                ("ZABCDPHONENUMBER", "ABPhone", "Phone", "phones"),
                ("ZFULLNUMBER", "Number", "phone", "value"),
            )
            table = str(schema["table"])
            selected = [
                "c.%s AS record_id" % _quote_identifier(str(schema["id"]))
            ]
            for key in (
                "stable_id",
                "first_name",
                "last_name",
                "organization",
                "nickname",
                "note",
                "created",
                "modified",
            ):
                column = schema.get(key)
                if column:
                    selected.append(
                        "c.%s AS %s" % (_quote_identifier(str(column)), key)
                    )
                else:
                    selected.append("NULL AS %s" % key)
            query = "SELECT %s FROM %s AS c ORDER BY c.%s LIMIT ?" % (
                ", ".join(selected),
                _quote_identifier(table),
                _quote_identifier(str(schema["id"])),
            )
            rows = list(connection.execute(query, (max_records + 1,)))
            truncated = len(rows) > max_records
            rows = rows[:max_records]
            if truncated:
                _append_diagnostic(
                    diagnostics,
                    "apple_contacts",
                    "record_limit_reached",
                    max_records=max_records,
                )

            for row in rows:
                first, first_redactions = _clean_text(row["first_name"], 512)
                last, last_redactions = _clean_text(row["last_name"], 512)
                organization, organization_redactions = _clean_text(
                    row["organization"], 1024
                )
                nickname, nickname_redactions = _clean_text(row["nickname"], 512)
                note, note_redactions = _clean_text(
                    row["note"], max_text_chars // 2
                )
                emails, emails_truncated, email_redactions = _related_values(
                    connection,
                    email_schema,
                    row["record_id"],
                    max_values,
                    1024,
                )
                phones, phones_truncated, phone_redactions = _related_values(
                    connection,
                    phone_schema,
                    row["record_id"],
                    max_values,
                    512,
                )
                display_name = " ".join(value for value in (first, last) if value)
                title = display_name or organization or nickname or "Unnamed contact"
                lines = ["Apple Contact", "Name: %s" % title]
                if organization and organization != title:
                    lines.append("Organization: %s" % organization)
                if nickname and nickname != title:
                    lines.append("Nickname: %s" % nickname)
                lines.extend("Email: %s" % value for value in emails)
                lines.extend("Phone: %s" % value for value in phones)
                if note:
                    lines.append("Note: %s" % note)
                content, content_redactions = _clean_text(
                    "\n".join(lines), max_text_chars
                )
                identity = row["stable_id"] or row["record_id"]
                yield Document(
                    source_type="apple_contacts",
                    source_uri=_source_uri(
                        "apple-contacts", database_fingerprint, identity
                    ),
                    title=title,
                    content=content,
                    project="apple_contacts",
                    created_at=_timestamp(row["created"]),
                    modified_at=_timestamp(row["modified"]),
                    metadata={
                        "adapter": "apple_contacts_sqlite",
                        "database_fingerprint": database_fingerprint,
                        "schema_table": table,
                        "read_mode": read_mode,
                        "email_count": len(emails),
                        "phone_count": len(phones),
                        "email_values_truncated": emails_truncated,
                        "phone_values_truncated": phones_truncated,
                        "record_limit_applied": max_records,
                        "source_truncated": truncated,
                        "redactions": (
                            first_redactions
                            + last_redactions
                            + organization_redactions
                            + nickname_redactions
                            + note_redactions
                            + email_redactions
                            + phone_redactions
                            + content_redactions
                        ),
                        "provenance": {
                            "platform": "macos",
                            "application": "Apple Contacts",
                            "database": database_fingerprint,
                            "record": hashlib.sha256(
                                str(identity).encode("utf-8", errors="replace")
                            ).hexdigest()[:20],
                        },
                    },
                )
    except (OSError, sqlite3.Error, ValueError) as error:
        _append_diagnostic(
            diagnostics, "apple_contacts", _read_error_code(error)
        )
        return

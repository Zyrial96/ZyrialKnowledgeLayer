"""Privacy-preserving, read-only Apple Notes SQLite adapter.

Apple does not publish a stable SQLite schema for Notes.  This adapter therefore
recognizes a deliberately small set of observed column variants and fails
closed when the minimum schema cannot be proven.  It never attempts to decrypt
locked notes or heuristically scrape protobuf payloads.
"""

import datetime
import hashlib
import math
import os
import re
import sqlite3
import tempfile
import zlib
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from .models import Document
from .redact import redact_secrets


APPLE_EPOCH_OFFSET_SECONDS = 978307200
SAFE_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

CONFIG_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "path": {"type": "string"},
        "snapshot": {"type": "boolean", "default": True},
        "max_records": {
            "type": "integer",
            "minimum": 1,
            "maximum": 100000,
            "default": 10000,
        },
        "max_text_chars": {
            "type": "integer",
            "minimum": 256,
            "maximum": 1000000,
            "default": 100000,
        },
        "max_blob_bytes": {
            "type": "integer",
            "minimum": 1024,
            "maximum": 16777216,
            "default": 2097152,
        },
        "include_body": {"type": "boolean", "default": True},
    },
    "required": ["path"],
    "additionalProperties": False,
}


def _settings(config: Dict[str, Any], section: str) -> Dict[str, Any]:
    if not isinstance(config, dict):
        raise ValueError("%s configuration must be an object" % section)
    value: Any = config
    if "path" not in config:
        value = config.get(section, config)
    if not isinstance(value, dict):
        raise ValueError("%s configuration must be an object" % section)
    return value


def _positive_integer(
    settings: Dict[str, Any],
    key: str,
    default: int,
    minimum: int,
    maximum: int,
) -> int:
    try:
        value = int(settings.get(key, default))
    except (TypeError, ValueError):
        raise ValueError("%s must be an integer" % key)
    if value < minimum or value > maximum:
        raise ValueError("%s must be between %d and %d" % (key, minimum, maximum))
    return value


def _database_path(settings: Dict[str, Any]) -> Path:
    value = settings.get("path")
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValueError("path must be a non-empty string")
    return Path(value).expanduser()


def _append_diagnostic(
    diagnostics: Optional[List[Dict[str, Any]]],
    source: str,
    code: str,
    **details: Any
) -> None:
    if diagnostics is None:
        return
    value: Dict[str, Any] = {"source": source, "status": "unavailable", "code": code}
    for key, item in details.items():
        if isinstance(item, (bool, float, int)) or item is None:
            value[key] = item
        elif isinstance(item, str) and SAFE_IDENTIFIER.fullmatch(item):
            value[key] = item
    diagnostics.append(value)


def _read_error_code(error: BaseException) -> str:
    if isinstance(error, PermissionError):
        return "access_denied"
    if isinstance(error, FileNotFoundError):
        return "source_missing"
    if isinstance(error, sqlite3.OperationalError):
        message = str(error).casefold()
        if any(
            marker in message
            for marker in (
                "authorization denied",
                "not authorized",
                "operation not permitted",
                "permission denied",
            )
        ):
            return "access_denied"
    return "read_failed"


def _quote_identifier(value: str) -> str:
    if not SAFE_IDENTIFIER.fullmatch(value):
        raise ValueError("unsupported SQLite identifier")
    return '"%s"' % value


def _table_columns(connection: sqlite3.Connection, table: str) -> Dict[str, str]:
    quoted = _quote_identifier(table)
    result: Dict[str, str] = {}
    for row in connection.execute("PRAGMA table_info(%s)" % quoted):
        name = str(row[1])
        if SAFE_IDENTIFIER.fullmatch(name):
            result[name.casefold()] = name
    return result


def _tables(connection: sqlite3.Connection) -> Dict[str, str]:
    result: Dict[str, str] = {}
    for row in connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
    ):
        name = str(row[0])
        if SAFE_IDENTIFIER.fullmatch(name):
            result[name.casefold()] = name
    return result


def _choose(mapping: Dict[str, str], candidates: Sequence[str]) -> Optional[str]:
    for candidate in candidates:
        value = mapping.get(candidate.casefold())
        if value:
            return value
    return None


def _bool_setting(settings: Dict[str, Any], key: str, default: bool) -> bool:
    value = settings.get(key, default)
    if not isinstance(value, bool):
        raise ValueError("%s must be a boolean" % key)
    return value


def _apply_read_pragmas(connection: sqlite3.Connection) -> None:
    connection.execute("PRAGMA query_only=ON")
    connection.execute("PRAGMA trusted_schema=OFF")
    row = connection.execute("PRAGMA query_only").fetchone()
    if row is None or int(row[0]) != 1:
        raise sqlite3.OperationalError("query_only could not be enabled")


@contextmanager
def _open_readonly_database(
    path: Path, snapshot: bool
) -> Iterator[Tuple[sqlite3.Connection, str, str]]:
    """Open an Apple database without permitting writes to the source.

    Snapshot mode uses SQLite's online backup API from a ``mode=ro`` source so
    committed WAL pages are included.  The private temporary copy is then
    reopened as immutable and deleted on exit.
    """

    resolved = path.resolve(strict=True)
    if not resolved.is_file():
        raise OSError("database is not a regular file")
    with resolved.open("rb") as preflight:
        preflight.read(16)
    fingerprint = hashlib.sha256(
        str(resolved).encode("utf-8", errors="surrogatepass")
    ).hexdigest()[:20]
    temporary: Optional[tempfile.TemporaryDirectory] = None
    connection: Optional[sqlite3.Connection] = None
    try:
        if snapshot:
            temporary = tempfile.TemporaryDirectory(prefix="zyrial-apple-read-")
            os.chmod(temporary.name, 0o700)
            snapshot_path = Path(temporary.name) / "snapshot.sqlite"
            source_uri = resolved.as_uri() + "?mode=ro"
            source = sqlite3.connect(source_uri, uri=True, timeout=2.0)
            target: Optional[sqlite3.Connection] = None
            try:
                _apply_read_pragmas(source)
                target = sqlite3.connect(str(snapshot_path), timeout=2.0)
                source.backup(target)
            finally:
                if target is not None:
                    target.close()
                source.close()
            os.chmod(str(snapshot_path), 0o600)
            database_uri = snapshot_path.resolve().as_uri() + "?mode=ro&immutable=1"
            read_mode = "snapshot"
        else:
            database_uri = resolved.as_uri() + "?mode=ro&immutable=1"
            read_mode = "immutable"
        connection = sqlite3.connect(database_uri, uri=True, timeout=2.0)
        connection.row_factory = sqlite3.Row
        _apply_read_pragmas(connection)
        yield connection, fingerprint, read_mode
    finally:
        if connection is not None:
            connection.close()
        if temporary is not None:
            temporary.cleanup()


def _timestamp(value: Any) -> Optional[float]:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return None
        try:
            parsed = datetime.datetime.fromisoformat(stripped.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=datetime.timezone.utc)
            result = float(parsed.timestamp())
        except (TypeError, ValueError, OverflowError):
            try:
                value = float(stripped)
            except (TypeError, ValueError, OverflowError):
                return None
        else:
            return result if 0 <= result <= 253402300799 else None
    try:
        numeric = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(numeric):
        return None
    if numeric > 253402300799:
        numeric /= 1000.0
    if numeric < 978307200:
        numeric += APPLE_EPOCH_OFFSET_SECONDS
    if numeric < 0 or numeric > 253402300799:
        return None
    return float(numeric)


def _clean_text(value: Any, limit: int) -> Tuple[str, int]:
    text = str(value or "").replace("\x00", "")
    text = "\n".join(" ".join(line.split()) for line in text.splitlines())
    text = text.strip()[:limit]
    return redact_secrets(text)


def _source_uri(namespace: str, database_fingerprint: str, identity: Any) -> str:
    digest = hashlib.sha256(
        ("%s\0%s\0%s" % (namespace, database_fingerprint, identity)).encode(
            "utf-8", errors="replace"
        )
    ).hexdigest()[:24]
    return "%s://%s/items/%s" % (namespace, database_fingerprint, digest)


def _decode_note_body(
    value: Any, max_blob_bytes: int, max_text_chars: int
) -> Tuple[str, str, int]:
    if value is None:
        return "", "not_present", 0
    if isinstance(value, str):
        text, redactions = _clean_text(value, max_text_chars)
        return text, "decoded_text" if text else "empty", redactions
    if not isinstance(value, bytes):
        return "", "unsupported_type", 0
    if len(value) > max_blob_bytes:
        return "", "blob_limit", 0
    payload = value
    if payload.startswith(b"\x1f\x8b"):
        try:
            decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
            payload = decompressor.decompress(payload, max_text_chars * 4 + 1)
            if decompressor.unconsumed_tail or len(payload) > max_text_chars * 4:
                return "", "decoded_size_limit", 0
        except zlib.error:
            return "", "invalid_gzip", 0
    try:
        decoded = payload.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return "", "unsupported_encoding", 0
    if "\x00" in decoded:
        return "", "structured_payload", 0
    control_count = sum(
        1 for character in decoded if ord(character) < 32 and character not in "\n\r\t"
    )
    if control_count or not decoded.strip():
        return "", "structured_payload", 0
    text, redactions = _clean_text(decoded, max_text_chars)
    return text, "decoded_utf8" if text else "empty", redactions


def _notes_schema(
    connection: sqlite3.Connection,
) -> Optional[Dict[str, Optional[str]]]:
    tables = _tables(connection)
    note_table = _choose(
        tables, ("ZICCLOUDSYNCINGOBJECT", "ZICNOTES", "notes", "Note")
    )
    if note_table is None:
        return None
    columns = _table_columns(connection, note_table)
    result: Dict[str, Optional[str]] = {
        "table": note_table,
        "id": _choose(columns, ("Z_PK", "ROWID", "id")),
        "stable_id": _choose(
            columns, ("ZIDENTIFIER", "ZUNIQUEIDENTIFIER", "uuid", "identifier")
        ),
        "title": _choose(columns, ("ZTITLE1", "ZTITLE", "title", "name")),
        "snippet": _choose(columns, ("ZSNIPPET", "snippet", "summary")),
        "folder_id": _choose(columns, ("ZFOLDER", "folder_id", "folder")),
        "folder_title": _choose(
            columns, ("ZTITLE2", "folder_title", "folder_name")
        ),
        "created": _choose(
            columns, ("ZCREATIONDATE1", "ZCREATIONDATE", "created_at", "created")
        ),
        "modified": _choose(
            columns,
            ("ZMODIFICATIONDATE1", "ZMODIFICATIONDATE", "modified_at", "modified"),
        ),
        "locked": _choose(
            columns,
            (
                "ZISPASSWORDPROTECTED",
                "ZPASSWORDPROTECTED",
                "is_locked",
                "locked",
            ),
        ),
        "inline_body": _choose(columns, ("body", "content", "text")),
    }
    if result["id"] is None or (result["title"] is None and result["snippet"] is None):
        return None

    data_table = _choose(tables, ("ZICNOTEDATA", "note_data", "NoteData"))
    if data_table is not None:
        data_columns = _table_columns(connection, data_table)
        note_fk = _choose(data_columns, ("ZNOTE", "note_id", "note"))
        body = _choose(data_columns, ("ZDATA", "data", "body", "content"))
        if note_fk is not None and body is not None:
            result["data_table"] = data_table
            result["data_note_fk"] = note_fk
            result["data_body"] = body
    return result


def iter_apple_notes(
    config: Dict[str, Any],
    diagnostics: Optional[List[Dict[str, Any]]] = None,
) -> Iterator[Document]:
    """Yield bounded Apple Notes documents or no data on access/schema failure."""

    try:
        settings = _settings(config, "apple_notes")
        path = _database_path(settings)
        snapshot = _bool_setting(settings, "snapshot", True)
        include_body = _bool_setting(settings, "include_body", True)
        max_records = _positive_integer(
            settings, "max_records", 10000, 1, 100000
        )
        max_text_chars = _positive_integer(
            settings, "max_text_chars", 100000, 256, 1000000
        )
        max_blob_bytes = _positive_integer(
            settings, "max_blob_bytes", 2097152, 1024, 16777216
        )
    except ValueError:
        _append_diagnostic(diagnostics, "apple_notes", "invalid_configuration")
        return

    try:
        with _open_readonly_database(path, snapshot) as (
            connection,
            database_fingerprint,
            read_mode,
        ):
            schema = _notes_schema(connection)
            if schema is None:
                _append_diagnostic(
                    diagnostics, "apple_notes", "unsupported_schema"
                )
                return
            table = str(schema["table"])
            selected = [
                "n.%s AS record_id" % _quote_identifier(str(schema["id"]))
            ]
            for key in (
                "stable_id",
                "title",
                "snippet",
                "folder_id",
                "created",
                "modified",
                "locked",
                "inline_body",
            ):
                column = schema.get(key)
                if column:
                    selected.append(
                        "n.%s AS %s" % (_quote_identifier(str(column)), key)
                    )
                else:
                    selected.append("NULL AS %s" % key)
            joins: List[str] = []
            if schema.get("data_table") and include_body:
                selected.append(
                    "d.%s AS note_body"
                    % _quote_identifier(str(schema["data_body"]))
                )
                joins.append(
                    "LEFT JOIN %s AS d ON d.%s = n.%s"
                    % (
                        _quote_identifier(str(schema["data_table"])),
                        _quote_identifier(str(schema["data_note_fk"])),
                        _quote_identifier(str(schema["id"])),
                    )
                )
            else:
                selected.append("NULL AS note_body")
            if schema.get("folder_id") and schema.get("folder_title"):
                selected.append(
                    "f.%s AS folder_title"
                    % _quote_identifier(str(schema["folder_title"]))
                )
                joins.append(
                    "LEFT JOIN %s AS f ON f.%s = n.%s"
                    % (
                        _quote_identifier(table),
                        _quote_identifier(str(schema["id"])),
                        _quote_identifier(str(schema["folder_id"])),
                    )
                )
            else:
                selected.append("NULL AS folder_title")
            predicates: List[str] = []
            if schema.get("title"):
                predicates.append(
                    "n.%s IS NOT NULL" % _quote_identifier(str(schema["title"]))
                )
            if schema.get("snippet"):
                predicates.append(
                    "n.%s IS NOT NULL" % _quote_identifier(str(schema["snippet"]))
                )
            where = " WHERE " + " OR ".join(predicates) if predicates else ""
            query = "SELECT %s FROM %s AS n %s%s ORDER BY n.%s LIMIT ?" % (
                ", ".join(selected),
                _quote_identifier(table),
                " ".join(joins),
                where,
                _quote_identifier(str(schema["id"])),
            )
            rows = list(connection.execute(query, (max_records + 1,)))
            truncated = len(rows) > max_records
            rows = rows[:max_records]
            if truncated:
                _append_diagnostic(
                    diagnostics,
                    "apple_notes",
                    "record_limit_reached",
                    max_records=max_records,
                )

            for row in rows:
                title, title_redactions = _clean_text(
                    row["title"] or row["snippet"] or "Untitled note", 512
                )
                snippet, snippet_redactions = _clean_text(
                    row["snippet"], min(max_text_chars, 4096)
                )
                folder, folder_redactions = _clean_text(row["folder_title"], 512)
                locked = bool(row["locked"])
                body = ""
                if locked:
                    body_status = "locked"
                    body_redactions = 0
                elif not include_body:
                    body_status = "disabled"
                    body_redactions = 0
                else:
                    body_value = (
                        row["note_body"]
                        if row["note_body"] is not None
                        else row["inline_body"]
                    )
                    body, body_status, body_redactions = _decode_note_body(
                        body_value, max_blob_bytes, max_text_chars
                    )
                lines = ["Apple Note", "Title: %s" % (title or "Untitled note")]
                if folder:
                    lines.append("Folder: %s" % folder)
                if snippet and snippet != body:
                    lines.append("Snippet: %s" % snippet)
                if body:
                    lines.extend(("Body:", body))
                else:
                    lines.append("Body status: %s" % body_status)
                content, content_redactions = _clean_text(
                    "\n".join(lines), max_text_chars
                )
                identity = row["stable_id"] or row["record_id"]
                yield Document(
                    source_type="apple_notes",
                    source_uri=_source_uri(
                        "apple-notes", database_fingerprint, identity
                    ),
                    title=title or "Untitled note",
                    content=content,
                    project="apple_notes",
                    created_at=_timestamp(row["created"]),
                    modified_at=_timestamp(row["modified"]),
                    metadata={
                        "adapter": "apple_notes_sqlite",
                        "database_fingerprint": database_fingerprint,
                        "schema_table": table,
                        "read_mode": read_mode,
                        "body_status": body_status,
                        "locked": locked,
                        "folder": folder,
                        "record_limit_applied": max_records,
                        "source_truncated": truncated,
                        "redactions": (
                            title_redactions
                            + snippet_redactions
                            + folder_redactions
                            + body_redactions
                            + content_redactions
                        ),
                        "provenance": {
                            "platform": "macos",
                            "application": "Apple Notes",
                            "database": database_fingerprint,
                            "record": hashlib.sha256(
                                str(identity).encode("utf-8", errors="replace")
                            ).hexdigest()[:20],
                        },
                    },
                )
    except (OSError, sqlite3.Error, ValueError) as error:
        _append_diagnostic(
            diagnostics, "apple_notes", _read_error_code(error)
        )
        return

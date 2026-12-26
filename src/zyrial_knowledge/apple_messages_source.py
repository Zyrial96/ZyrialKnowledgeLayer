"""Bounded, read-only ingestion for the local macOS Messages database.

The adapter never opens ``chat.db`` for writing.  It either creates a private
SQLite backup through a read-only source connection or opens the database with
SQLite's immutable URI flag.  Documents contain message text plus bounded chat,
handle, and attachment metadata; attachment bytes are never read.
"""

import datetime
import hashlib
import math
import os
import plistlib
import re
import sqlite3
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Set, Tuple
from urllib.parse import quote

from .models import Document
from .redact import redact_secrets


APPLE_EPOCH = 978307200.0
IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
DEFAULT_DATABASE = "~/Library/Messages/chat.db"
SERIALIZATION_WORDS = {
    "$archiver",
    "$objects",
    "$top",
    "$version",
    "NSMutableAttributedString",
    "NSAttributedString",
    "NSDictionary",
    "NSObject",
    "NSString",
    "streamtyped",
}


class AppleMessagesSourceError(RuntimeError):
    """A fail-closed source error carrying path-free status diagnostics."""

    def __init__(
        self, status: str, message: str, diagnostics: Optional[Dict[str, Any]] = None
    ) -> None:
        super().__init__("%s: %s" % (status, message))
        self.status = status
        self.diagnostics = dict(diagnostics or {}, status=status)


def _integer(
    settings: Dict[str, Any], key: str, default: int, minimum: int, maximum: int
) -> int:
    try:
        value = int(settings.get(key, default))
    except (TypeError, ValueError):
        raise AppleMessagesSourceError("invalid_config", "%s must be an integer" % key)
    if value < minimum or value > maximum:
        raise AppleMessagesSourceError(
            "invalid_config", "%s is outside the permitted range" % key
        )
    return value


def _settings(config: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(config, dict):
        raise AppleMessagesSourceError(
            "invalid_config", "Apple Messages configuration must be an object"
        )
    value: Any = config
    if "database" not in value and "max_documents" not in value:
        value = config.get("apple_messages") or value
    if not isinstance(value, dict):
        raise AppleMessagesSourceError(
            "invalid_config", "Apple Messages configuration must be an object"
        )
    return value


def _source_id(settings: Dict[str, Any]) -> str:
    label = str(settings.get("source_instance") or "local")
    digest = hashlib.sha256(label.encode("utf-8", errors="replace")).hexdigest()[:12]
    return "local-%s" % digest


def _hash_identifier(kind: str, value: Any) -> str:
    rendered = "%s:%s" % (kind, str(value or ""))
    return hashlib.sha256(rendered.encode("utf-8", errors="replace")).hexdigest()[:32]


def _source_uri(source_id: str, guid: Any, record_id: Any) -> str:
    stable = str(guid or "").strip() or "row:%s" % str(record_id or "")
    return "apple-messages://%s/messages/%s" % (
        quote(source_id, safe="-._"),
        _hash_identifier("message", stable),
    )


def _redacted(value: Any, limit: int) -> str:
    compact = " ".join(str(value or "").replace("\x00", "").split())
    safe, _count = redact_secrets(compact)
    return safe[:limit]


def _redact_value(value: Any, limit: int = 2048) -> Any:
    if isinstance(value, str):
        return _redacted(value, limit)
    if isinstance(value, list):
        return [_redact_value(item, limit) for item in value]
    if isinstance(value, dict):
        return {
            _redacted(key, 128): _redact_value(item, limit)
            for key, item in value.items()
        }
    if isinstance(value, (bool, int, float)) or value is None:
        return value
    return _redacted(value, limit)


def _timestamp(value: Any) -> Optional[float]:
    try:
        raw = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(raw) or raw < 0:
        return None
    if raw > 100000000000000.0:
        raw /= 1000000000.0
    elif raw > 100000000000.0:
        raw /= 1000000.0
    timestamp = APPLE_EPOCH + raw
    if timestamp < APPLE_EPOCH or timestamp > 253402300799:
        return None
    return timestamp


def _plist_strings(value: Any, preferred: bool = False) -> List[str]:
    found: List[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            key_text = str(key)
            item_preferred = preferred or key_text in (
                "NS.string",
                "NSString",
                "string",
            )
            if isinstance(item, str) and item_preferred:
                found.append(item)
            else:
                found.extend(_plist_strings(item, item_preferred))
    elif isinstance(value, (list, tuple)):
        for item in value:
            found.extend(_plist_strings(item, preferred))
    elif isinstance(value, str) and preferred:
        found.append(value)
    return found


def _printable_runs(blob: bytes, max_chars: int) -> List[str]:
    candidates: List[str] = []
    for raw in re.findall(rb"[^\x00-\x08\x0b\x0c\x0e-\x1f\x7f]{2,}", blob):
        text = raw.decode("utf-8", errors="ignore").strip()
        if not text or text in SERIALIZATION_WORDS:
            continue
        if text.startswith(("NSMutable", "NSAttributed", "NSDictionary", "NSObject")):
            continue
        visible = sum(character.isprintable() for character in text)
        if visible < max(2, int(len(text) * 0.85)):
            continue
        candidates.append(text[:max_chars])
    return candidates


def _decode_attributed_body(value: Any, max_bytes: int, max_chars: int) -> str:
    """Conservatively recover visible strings from known Apple archives."""
    if not isinstance(value, (bytes, bytearray, memoryview)):
        return ""
    blob = bytes(value)
    if not blob or len(blob) > max_bytes:
        return ""
    candidates: List[str] = []
    if blob.startswith(b"bplist00"):
        try:
            candidates.extend(_plist_strings(plistlib.loads(blob)))
        except (ValueError, TypeError, OverflowError, plistlib.InvalidFileException):
            return ""
    else:
        marker_positions = [
            position + len(marker)
            for marker in (b"NSString", b"NS.string")
            for position in [blob.find(marker)]
            if position >= 0
        ]
        if not marker_positions:
            return ""
        candidates.extend(_printable_runs(blob[min(marker_positions) :], max_chars))
    candidates = [
        " ".join(candidate.replace("\x00", "").split())
        for candidate in candidates
        if candidate
    ]
    candidates = [
        candidate
        for candidate in candidates
        if candidate and candidate not in SERIALIZATION_WORDS
    ]
    if not candidates:
        return ""
    best = max(candidates, key=lambda item: (len(item), item))
    return _redacted(best, max_chars)


def _database_path(settings: Dict[str, Any]) -> Path:
    raw = str(settings.get("database") or DEFAULT_DATABASE)
    if "\x00" in raw:
        raise AppleMessagesSourceError("invalid_config", "database path is invalid")
    return Path(raw).expanduser()


def _classify_source_error(error: BaseException) -> str:
    text = str(error).casefold()
    if isinstance(error, PermissionError) or any(
        marker in text
        for marker in (
            "authorization denied",
            "operation not permitted",
            "permission denied",
            "not authorized",
        )
    ):
        return "tcc_denied"
    if isinstance(error, FileNotFoundError):
        return "source_missing"
    return "read_error"


def _secure_snapshot(source: Path, maximum_bytes: int) -> Tuple[tempfile.TemporaryDirectory, Path]:
    try:
        stat = source.stat()
    except (OSError, ValueError) as error:
        status = _classify_source_error(error)
        raise AppleMessagesSourceError(status, "Messages database is unavailable")
    if not source.is_file():
        raise AppleMessagesSourceError(
            "source_missing", "Messages database is unavailable"
        )
    if stat.st_size > maximum_bytes:
        raise AppleMessagesSourceError(
            "database_limit_exceeded",
            "Messages database exceeds max_database_bytes",
            {"database_bytes": int(stat.st_size), "max_database_bytes": maximum_bytes},
        )
    try:
        with source.open("rb") as handle:
            handle.read(16)
    except OSError as error:
        status = _classify_source_error(error)
        raise AppleMessagesSourceError(status, "Messages database is unavailable")
    temporary = tempfile.TemporaryDirectory(prefix="zyrial-apple-messages-")
    os.chmod(temporary.name, 0o700)
    destination = Path(temporary.name) / "chat.snapshot.db"
    source_connection: Optional[sqlite3.Connection] = None
    snapshot_connection: Optional[sqlite3.Connection] = None
    try:
        source_connection = sqlite3.connect(
            source.resolve(strict=True).as_uri() + "?mode=ro",
            uri=True,
            timeout=2.0,
        )
        source_connection.execute("PRAGMA query_only=ON")
        source_connection.execute("PRAGMA trusted_schema=OFF")
        snapshot_connection = sqlite3.connect(str(destination), timeout=2.0)
        source_connection.backup(snapshot_connection)
        snapshot_connection.close()
        snapshot_connection = None
        os.chmod(destination, 0o600)
        return temporary, destination
    except (OSError, sqlite3.Error, ValueError) as error:
        temporary.cleanup()
        status = _classify_source_error(error)
        raise AppleMessagesSourceError(status, "Messages snapshot could not be read")
    finally:
        if snapshot_connection is not None:
            snapshot_connection.close()
        if source_connection is not None:
            source_connection.close()


def _open_immutable(path: Path) -> sqlite3.Connection:
    try:
        connection = sqlite3.connect(
            path.resolve(strict=True).as_uri() + "?mode=ro&immutable=1",
            uri=True,
            timeout=2.0,
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA query_only=ON")
        connection.execute("PRAGMA trusted_schema=OFF")
        return connection
    except (OSError, sqlite3.Error, ValueError) as error:
        status = _classify_source_error(error)
        raise AppleMessagesSourceError(status, "Messages database could not be opened")


def _tables(connection: sqlite3.Connection) -> Set[str]:
    return {
        str(row[0]).casefold()
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )
        if IDENTIFIER.fullmatch(str(row[0]))
    }


def _columns(connection: sqlite3.Connection, table: str) -> Dict[str, str]:
    if not IDENTIFIER.fullmatch(table):
        return {}
    return {
        str(row[1]).casefold(): str(row[1])
        for row in connection.execute('PRAGMA table_info("%s")' % table)
        if IDENTIFIER.fullmatch(str(row[1]))
    }


def _column(columns: Dict[str, str], *names: str) -> Optional[str]:
    for name in names:
        value = columns.get(name.casefold())
        if value is not None:
            return value
    return None


def _select_expression(
    columns: Dict[str, str], alias: str, output: str, *names: str
) -> str:
    value = _column(columns, *names)
    if value is None:
        return "NULL AS \"%s\"" % output
    return '%s."%s" AS "%s"' % (alias, value, output)


def _chat_values(
    connection: sqlite3.Connection,
    tables: Set[str],
    message_id: Any,
    max_chats: int,
) -> List[Dict[str, str]]:
    if "chat_message_join" not in tables or "chat" not in tables:
        return []
    join_columns = _columns(connection, "chat_message_join")
    chat_columns = _columns(connection, "chat")
    message_column = _column(join_columns, "message_id")
    chat_link_column = _column(join_columns, "chat_id")
    chat_id_column = _column(chat_columns, "ROWID", "id")
    if message_column is None or chat_link_column is None or chat_id_column is None:
        return []
    selected = [
        _select_expression(chat_columns, "c", "guid", "guid"),
        _select_expression(
            chat_columns, "c", "identifier", "chat_identifier", "room_name"
        ),
        _select_expression(chat_columns, "c", "display_name", "display_name"),
        _select_expression(chat_columns, "c", "service", "service_name", "service"),
    ]
    query = (
        "SELECT %s FROM chat_message_join AS j "
        "JOIN chat AS c ON c.\"%s\" = j.\"%s\" "
        "WHERE j.\"%s\" = ? ORDER BY c.\"%s\" LIMIT ?"
        % (
            ", ".join(selected),
            chat_id_column,
            chat_link_column,
            message_column,
            chat_id_column,
        )
    )
    result: List[Dict[str, str]] = []
    for row in connection.execute(query, (message_id, max_chats + 1)):
        result.append(
            {
                "chat_id": _hash_identifier(
                    "chat", row["guid"] or row["identifier"] or row["display_name"]
                ),
                "identifier": _redacted(row["identifier"], 512),
                "display_name": _redacted(row["display_name"], 512),
                "service": _redacted(row["service"], 80),
            }
        )
    if len(result) > max_chats:
        return result[:max_chats]
    return result


def _attachment_values(
    connection: sqlite3.Connection,
    tables: Set[str],
    message_id: Any,
    max_attachments: int,
) -> Tuple[List[Dict[str, Any]], bool]:
    if "message_attachment_join" not in tables or "attachment" not in tables:
        return [], False
    join_columns = _columns(connection, "message_attachment_join")
    attachment_columns = _columns(connection, "attachment")
    message_column = _column(join_columns, "message_id")
    attachment_link = _column(join_columns, "attachment_id")
    attachment_id = _column(attachment_columns, "ROWID", "id")
    if message_column is None or attachment_link is None or attachment_id is None:
        return [], False
    selected = [
        _select_expression(attachment_columns, "a", "guid", "guid"),
        _select_expression(
            attachment_columns, "a", "filename", "filename", "transfer_name"
        ),
        _select_expression(
            attachment_columns, "a", "transfer_name", "transfer_name"
        ),
        _select_expression(
            attachment_columns, "a", "mime_type", "mime_type", "uti"
        ),
        _select_expression(
            attachment_columns, "a", "total_bytes", "total_bytes", "file_size"
        ),
    ]
    query = (
        "SELECT %s FROM message_attachment_join AS j "
        "JOIN attachment AS a ON a.\"%s\" = j.\"%s\" "
        "WHERE j.\"%s\" = ? ORDER BY a.\"%s\" LIMIT ?"
        % (
            ", ".join(selected),
            attachment_id,
            attachment_link,
            message_column,
            attachment_id,
        )
    )
    attachments: List[Dict[str, Any]] = []
    for row in connection.execute(query, (message_id, max_attachments + 1)):
        raw_name = str(row["transfer_name"] or row["filename"] or "")
        name = _redacted(Path(raw_name).name, 512)
        try:
            size = max(0, int(row["total_bytes"] or 0))
        except (TypeError, ValueError, OverflowError):
            size = 0
        attachments.append(
            {
                "attachment_id": _hash_identifier(
                    "attachment", row["guid"] or "%s:%s" % (message_id, len(attachments))
                ),
                "name": name,
                "mime_type": _redacted(row["mime_type"], 160),
                "size_bytes": size,
                "metadata_only": True,
            }
        )
    truncated = len(attachments) > max_attachments
    return attachments[:max_attachments], truncated


def _read_documents(settings: Dict[str, Any]) -> Tuple[List[Document], Dict[str, Any]]:
    max_documents = _integer(settings, "max_documents", 50000, 1, 200000)
    max_database_bytes = _integer(
        settings, "max_database_bytes", 4 * 1024 * 1024 * 1024, 1024, 16 * 1024 * 1024 * 1024
    )
    max_text_chars = _integer(settings, "max_text_chars", 200000, 1, 1000000)
    max_attributed_bytes = _integer(
        settings, "max_attributed_body_bytes", 2 * 1024 * 1024, 1, 16 * 1024 * 1024
    )
    max_attachments = _integer(settings, "max_attachments_per_message", 50, 0, 500)
    max_chats = _integer(settings, "max_chats_per_message", 20, 0, 200)
    max_total_chars = _integer(
        settings, "max_total_chars", 100000000, 1, 1000000000
    )
    source_id = _source_id(settings)
    database = _database_path(settings)
    use_snapshot = bool(settings.get("snapshot_copy", True))
    temporary: Optional[tempfile.TemporaryDirectory] = None
    connection: Optional[sqlite3.Connection] = None
    try:
        if use_snapshot:
            temporary, readable_path = _secure_snapshot(database, max_database_bytes)
        else:
            try:
                size = database.stat().st_size
            except OSError as error:
                raise AppleMessagesSourceError(
                    _classify_source_error(error), "Messages database is unavailable"
                )
            if size > max_database_bytes:
                raise AppleMessagesSourceError(
                    "database_limit_exceeded",
                    "Messages database exceeds max_database_bytes",
                )
            readable_path = database
        connection = _open_immutable(readable_path)
        tables = _tables(connection)
        if "message" not in tables:
            raise AppleMessagesSourceError(
                "schema_unsupported", "Messages schema has no message table"
            )
        message_columns = _columns(connection, "message")
        record_column = _column(message_columns, "ROWID", "id")
        text_column = _column(message_columns, "text")
        attributed_column = _column(
            message_columns, "attributedBody", "attributed_body"
        )
        if record_column is None or (text_column is None and attributed_column is None):
            raise AppleMessagesSourceError(
                "schema_unsupported", "Messages schema lacks required message fields"
            )
        selected = [
            _select_expression(message_columns, "m", "record_id", "ROWID", "id"),
            _select_expression(message_columns, "m", "guid", "guid"),
            _select_expression(message_columns, "m", "text", "text"),
            _select_expression(
                message_columns, "m", "attributed_body", "attributedBody", "attributed_body"
            ),
            _select_expression(message_columns, "m", "date", "date"),
            _select_expression(message_columns, "m", "date_read", "date_read"),
            _select_expression(message_columns, "m", "is_from_me", "is_from_me"),
            _select_expression(message_columns, "m", "service", "service"),
            _select_expression(message_columns, "m", "handle_id", "handle_id"),
        ]
        order_column = _column(message_columns, "date", "ROWID", "id")
        rows = list(
            connection.execute(
                'SELECT %s FROM message AS m ORDER BY m."%s" DESC LIMIT ?'
                % (", ".join(selected), order_column),
                (max_documents + 1,),
            )
        )
        if len(rows) > max_documents:
            raise AppleMessagesSourceError(
                "document_limit_exceeded",
                "Messages source exceeds max_documents",
                {"max_documents": max_documents},
            )
        handle_columns = _columns(connection, "handle") if "handle" in tables else {}
        handle_record_column = _column(handle_columns, "ROWID", "id")
        handle_value_column = _column(handle_columns, "id", "uncanonicalized_id")
        handle_service_column = _column(handle_columns, "service")
        documents: List[Document] = []
        total_chars = 0
        attributed_recovered = 0
        for row in rows:
            text = _redacted(row["text"], max_text_chars)
            text_origin = "text"
            if not text:
                text = _decode_attributed_body(
                    row["attributed_body"], max_attributed_bytes, max_text_chars
                )
                text_origin = "attributed_body" if text else "none"
                if text:
                    attributed_recovered += 1
            handle = ""
            handle_service = ""
            if (
                row["handle_id"] is not None
                and handle_record_column is not None
                and handle_value_column is not None
            ):
                fields = ['h."%s" AS value' % handle_value_column]
                if handle_service_column is None:
                    fields.append("NULL AS service")
                else:
                    fields.append('h."%s" AS service' % handle_service_column)
                handle_row = connection.execute(
                    'SELECT %s FROM handle AS h WHERE h."%s" = ? LIMIT 1'
                    % (", ".join(fields), handle_record_column),
                    (row["handle_id"],),
                ).fetchone()
                if handle_row is not None:
                    handle = _redacted(handle_row["value"], 512)
                    handle_service = _redacted(handle_row["service"], 80)
            chats = _chat_values(
                connection, tables, row["record_id"], max_chats
            )
            attachments, attachments_truncated = _attachment_values(
                connection, tables, row["record_id"], max_attachments
            )
            timestamp = _timestamp(row["date"])
            lines = [
                "Apple Messages message",
                "Direction: %s"
                % ("outgoing" if bool(row["is_from_me"]) else "incoming"),
            ]
            if handle:
                lines.append("Handle: %s" % handle)
            chat_labels = [
                chat["display_name"] or chat["identifier"]
                for chat in chats
                if chat["display_name"] or chat["identifier"]
            ]
            if chat_labels:
                lines.append("Chats: %s" % ", ".join(chat_labels))
            if attachments:
                lines.append(
                    "Attachments: %s"
                    % ", ".join(
                        attachment["name"] or attachment["mime_type"] or "attachment"
                        for attachment in attachments
                    )
                )
            lines.extend(["", text or "[No visible message text]"])
            content, _count = redact_secrets("\n".join(lines))
            total_chars += len(content)
            if total_chars > max_total_chars:
                raise AppleMessagesSourceError(
                    "content_limit_exceeded",
                    "Messages source exceeds max_total_chars",
                    {"max_total_chars": max_total_chars},
                )
            date_label = (
                datetime.datetime.fromtimestamp(
                    timestamp, datetime.timezone.utc
                ).isoformat()
                if timestamp is not None
                else "unknown date"
            )
            title = "Apple message %s" % date_label
            document = Document(
                source_type="apple_messages",
                source_uri=_source_uri(source_id, row["guid"], row["record_id"]),
                title=title,
                content=content,
                project="apple_messages",
                session_id=(
                    chats[0]["chat_id"]
                    if chats
                    else _hash_identifier("thread", handle or row["record_id"])
                ),
                created_at=timestamp,
                modified_at=_timestamp(row["date_read"]) or timestamp,
                metadata={
                    "platform": "macos-messages",
                    "adapter": "apple_messages_source",
                    "adapter_version": 1,
                    "access_mode": "read_only_snapshot"
                    if use_snapshot
                    else "immutable",
                    "source_instance": source_id,
                    "source_database": "Messages/chat.db",
                    "source_table": "message",
                    "record_id_hash": _hash_identifier(
                        "message-row", row["record_id"]
                    ),
                    "message_guid_hash": _hash_identifier(
                        "message-guid", row["guid"] or row["record_id"]
                    ),
                    "text_origin": text_origin,
                    "is_from_me": bool(row["is_from_me"]),
                    "service": _redacted(row["service"], 80),
                    "handle": handle,
                    "handle_hash": _hash_identifier("handle", handle) if handle else "",
                    "handle_service": handle_service,
                    "chats": chats,
                    "attachments": attachments,
                    "attachments_truncated": attachments_truncated,
                    "attachment_bytes_read": False,
                },
            )
            document.metadata = _redact_value(document.metadata)
            documents.append(document)
        diagnostics = {
            "status": "ok",
            "source_type": "apple_messages",
            "source_instance": source_id,
            "access_mode": "read_only_snapshot" if use_snapshot else "immutable",
            "documents": len(documents),
            "text_documents": sum(
                1 for item in documents if item.metadata.get("text_origin") != "none"
            ),
            "attributed_body_recovered": attributed_recovered,
            "total_chars": total_chars,
            "schema_tables": sorted(
                table
                for table in (
                    "message",
                    "handle",
                    "chat",
                    "chat_message_join",
                    "attachment",
                    "message_attachment_join",
                )
                if table in tables
            ),
        }
        return documents, diagnostics
    except AppleMessagesSourceError:
        raise
    except (OSError, sqlite3.Error, ValueError) as error:
        status = _classify_source_error(error)
        if status == "read_error" and isinstance(error, sqlite3.Error):
            status = "schema_unsupported"
        raise AppleMessagesSourceError(status, "Messages source could not be read")
    finally:
        if connection is not None:
            connection.close()
        if temporary is not None:
            temporary.cleanup()


def diagnose_apple_messages(config: Dict[str, Any]) -> Dict[str, Any]:
    """Return path-free source health and schema diagnostics."""
    try:
        _documents, diagnostics = _read_documents(_settings(config))
        return diagnostics
    except AppleMessagesSourceError as error:
        return dict(
            {
                "status": error.status,
                "source_type": "apple_messages",
                "error_type": error.__class__.__name__,
                "message": str(error).split(": ", 1)[-1],
            },
            **{
                key: value
                for key, value in error.diagnostics.items()
                if key != "status"
            },
        )


def iter_apple_messages(config: Dict[str, Any]) -> Iterator[Document]:
    """Yield a bounded, all-or-nothing snapshot of local Messages records."""
    documents, _diagnostics = _read_documents(_settings(config))
    yield from documents

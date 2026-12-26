"""Bounded, read-only ingestion for local Apple Mail data.

Envelope Index databases are opened from a private read-only snapshot (or
directly with SQLite's immutable flag).  ``.emlx`` files are opened in binary
read mode only long enough to parse their bounded RFC 5322 message section.
MIME attachment payloads and Apple Mail trailer bytes are never indexed.
"""

import datetime
import email
import hashlib
import html
import math
import os
import re
import sqlite3
import tempfile
from email import policy
from email.parser import BytesParser
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple
from urllib.parse import quote

from .models import Document
from .redact import redact_secrets


IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
APPLE_EPOCH = 978307200.0


class AppleMailSourceError(RuntimeError):
    """A fail-closed source error carrying path-free status diagnostics."""

    def __init__(
        self, status: str, message: str, diagnostics: Optional[Dict[str, Any]] = None
    ) -> None:
        super().__init__("%s: %s" % (status, message))
        self.status = status
        self.diagnostics = dict(diagnostics or {}, status=status)


class _VisibleHTML(HTMLParser):
    def __init__(self, max_chars: int) -> None:
        HTMLParser.__init__(self, convert_charrefs=True)
        self.max_chars = max_chars
        self.parts: List[str] = []
        self.length = 0
        self.suppressed = 0

    def handle_starttag(
        self, tag: str, attrs: Sequence[Tuple[str, Optional[str]]]
    ) -> None:
        if tag.casefold() in ("script", "style", "head", "svg"):
            self.suppressed += 1

    def handle_endtag(self, tag: str) -> None:
        if tag.casefold() in ("script", "style", "head", "svg") and self.suppressed:
            self.suppressed -= 1
        if tag.casefold() in ("br", "p", "div", "li", "tr"):
            self._append("\n")

    def handle_data(self, data: str) -> None:
        if not self.suppressed:
            self._append(data)

    def _append(self, value: str) -> None:
        if self.length >= self.max_chars:
            return
        bounded = value[: self.max_chars - self.length]
        self.parts.append(bounded)
        self.length += len(bounded)

    def text(self) -> str:
        return "\n".join(
            line.strip()
            for line in "".join(self.parts).splitlines()
            if line.strip()
        )


def _integer(
    settings: Dict[str, Any], key: str, default: int, minimum: int, maximum: int
) -> int:
    try:
        value = int(settings.get(key, default))
    except (TypeError, ValueError):
        raise AppleMailSourceError("invalid_config", "%s must be an integer" % key)
    if value < minimum or value > maximum:
        raise AppleMailSourceError(
            "invalid_config", "%s is outside the permitted range" % key
        )
    return value


def _settings(config: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(config, dict):
        raise AppleMailSourceError(
            "invalid_config", "Apple Mail configuration must be an object"
        )
    value: Any = config
    if (
        "envelope_indexes" not in value
        and "envelope_index" not in value
        and "emlx_roots" not in value
        and "max_documents" not in value
    ):
        value = config.get("apple_mail") or value
    if not isinstance(value, dict):
        raise AppleMailSourceError(
            "invalid_config", "Apple Mail configuration must be an object"
        )
    return value


def _source_id(settings: Dict[str, Any]) -> str:
    label = str(settings.get("source_instance") or "local")
    digest = hashlib.sha256(label.encode("utf-8", errors="replace")).hexdigest()[:12]
    return "local-%s" % digest


def _hash_identifier(kind: str, value: Any) -> str:
    rendered = "%s:%s" % (kind, str(value or ""))
    return hashlib.sha256(rendered.encode("utf-8", errors="replace")).hexdigest()[:32]


def _source_uri(source_id: str, message_id: str, fallback: str) -> str:
    identity = message_id.strip().casefold() or fallback
    return "apple-mail://%s/messages/%s" % (
        quote(source_id, safe="-._"),
        _hash_identifier("message", identity),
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


def _configured_paths(settings: Dict[str, Any], key: str) -> List[Path]:
    raw = settings.get(key)
    if raw is None:
        return []
    if isinstance(raw, str):
        values: Sequence[Any] = [raw]
    elif isinstance(raw, list):
        values = raw
    else:
        raise AppleMailSourceError("invalid_config", "%s must be a list" % key)
    paths: List[Path] = []
    for value in values:
        rendered = str(value)
        if not rendered or "\x00" in rendered:
            raise AppleMailSourceError("invalid_config", "%s contains an invalid path" % key)
        paths.append(Path(rendered).expanduser())
    return paths


def _default_sources() -> Tuple[List[Path], List[Path]]:
    mail_root = Path("~/Library/Mail").expanduser()
    try:
        entries = list(os.scandir(str(mail_root)))
        versions = sorted(
            (
                Path(entry.path)
                for entry in entries
                if entry.is_dir(follow_symlinks=False)
                and re.fullmatch(r"V[0-9]+", entry.name)
            ),
            key=lambda path: int(path.name[1:]),
            reverse=True,
        )
    except OSError as error:
        raise AppleMailSourceError(
            _classify_source_error(error), "Apple Mail data is unavailable"
        )
    if not versions:
        return [], []
    current = versions[0]
    envelope = current / "MailData" / "Envelope Index"
    return ([envelope] if envelope.exists() else []), [current]


def _timestamp(value: Any) -> Optional[float]:
    if isinstance(value, str):
        compact = value.strip()
        if not compact:
            return None
        try:
            parsed = parsedate_to_datetime(compact)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=datetime.timezone.utc)
            return parsed.timestamp()
        except (TypeError, ValueError, OverflowError):
            try:
                parsed_iso = datetime.datetime.fromisoformat(
                    compact.replace("Z", "+00:00")
                )
                if parsed_iso.tzinfo is None:
                    parsed_iso = parsed_iso.replace(tzinfo=datetime.timezone.utc)
                return parsed_iso.timestamp()
            except (TypeError, ValueError, OverflowError):
                return None
    try:
        raw = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(raw):
        return None
    if raw > 100000000000000.0:
        raw /= 1000000000.0
    if raw < 1000000000.0:
        raw += APPLE_EPOCH
    if raw < 0 or raw > 253402300799:
        return None
    return raw


def _secure_snapshot(
    source: Path, maximum_bytes: int, prefix: str
) -> Tuple[tempfile.TemporaryDirectory, Path]:
    try:
        stat = source.stat()
    except (OSError, ValueError) as error:
        raise AppleMailSourceError(
            _classify_source_error(error), "Apple Mail database is unavailable"
        )
    if not source.is_file():
        raise AppleMailSourceError(
            "source_missing", "Apple Mail database is unavailable"
        )
    if stat.st_size > maximum_bytes:
        raise AppleMailSourceError(
            "database_limit_exceeded",
            "Apple Mail database exceeds max_database_bytes",
            {"database_bytes": int(stat.st_size), "max_database_bytes": maximum_bytes},
        )
    try:
        with source.open("rb") as handle:
            handle.read(16)
    except OSError as error:
        raise AppleMailSourceError(
            _classify_source_error(error), "Apple Mail database is unavailable"
        )
    temporary = tempfile.TemporaryDirectory(prefix=prefix)
    os.chmod(temporary.name, 0o700)
    destination = Path(temporary.name) / "envelope.snapshot.db"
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
        raise AppleMailSourceError(
            _classify_source_error(error), "Apple Mail snapshot could not be read"
        )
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
        raise AppleMailSourceError(
            _classify_source_error(error), "Apple Mail database could not be opened"
        )


def _tables(connection: sqlite3.Connection) -> Dict[str, str]:
    return {
        str(row[0]).casefold(): str(row[0])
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


def _foreign_text(
    connection: sqlite3.Connection,
    tables: Dict[str, str],
    table_candidates: Sequence[str],
    value: Any,
    value_candidates: Sequence[str],
) -> str:
    if value is None:
        return ""
    for candidate in table_candidates:
        table = tables.get(candidate.casefold())
        if table is None:
            continue
        columns = _columns(connection, table)
        row_id = _column(columns, "ROWID", "id")
        text_column = _column(columns, *value_candidates)
        if row_id is None or text_column is None:
            continue
        row = connection.execute(
            'SELECT "%s" FROM "%s" WHERE "%s" = ? LIMIT 1'
            % (text_column, table, row_id),
            (value,),
        ).fetchone()
        if row is not None and row[0] is not None:
            return str(row[0])
    return str(value) if isinstance(value, str) else ""


def _envelope_documents(
    path: Path,
    settings: Dict[str, Any],
    source_id: str,
    remaining_documents: int,
) -> Tuple[List[Document], Dict[str, Any]]:
    maximum_bytes = _integer(
        settings, "max_database_bytes", 4 * 1024 * 1024 * 1024, 1024, 16 * 1024 * 1024 * 1024
    )
    max_header_chars = _integer(settings, "max_header_chars", 4096, 64, 32768)
    use_snapshot = bool(settings.get("snapshot_copy", True))
    temporary: Optional[tempfile.TemporaryDirectory] = None
    connection: Optional[sqlite3.Connection] = None
    try:
        if use_snapshot:
            temporary, readable_path = _secure_snapshot(
                path, maximum_bytes, "zyrial-apple-mail-"
            )
        else:
            try:
                size = path.stat().st_size
            except OSError as error:
                raise AppleMailSourceError(
                    _classify_source_error(error), "Apple Mail database is unavailable"
                )
            if size > maximum_bytes:
                raise AppleMailSourceError(
                    "database_limit_exceeded",
                    "Apple Mail database exceeds max_database_bytes",
                )
            readable_path = path
        connection = _open_immutable(readable_path)
        tables = _tables(connection)
        message_table = tables.get("messages") or tables.get("message")
        if message_table is None:
            raise AppleMailSourceError(
                "schema_unsupported", "Envelope Index has no messages table"
            )
        columns = _columns(connection, message_table)
        record_column = _column(columns, "ROWID", "id", "message_id")
        if record_column is None:
            raise AppleMailSourceError(
                "schema_unsupported", "Envelope Index messages have no record id"
            )
        selected = [
            _select_expression(columns, "m", "record_id", "ROWID", "id", "message_id"),
            _select_expression(
                columns, "m", "internet_message_id", "message_id", "messageid", "internet_message_id"
            ),
            _select_expression(columns, "m", "subject", "subject", "subject_id"),
            _select_expression(
                columns, "m", "sender", "sender", "sender_id", "from_address"
            ),
            _select_expression(columns, "m", "recipients", "to", "to_address", "recipients"),
            _select_expression(columns, "m", "cc", "cc", "cc_address"),
            _select_expression(
                columns, "m", "date_sent", "date_sent", "sent_date", "date"
            ),
            _select_expression(
                columns, "m", "date_received", "date_received", "received_date"
            ),
            _select_expression(
                columns, "m", "snippet", "snippet", "summary", "preview", "body"
            ),
            _select_expression(
                columns, "m", "mailbox", "mailbox", "mailbox_id"
            ),
        ]
        order_column = _column(
            columns, "date_received", "received_date", "date_sent", "date", "ROWID", "id"
        )
        rows = list(
            connection.execute(
                'SELECT %s FROM "%s" AS m ORDER BY m."%s" DESC LIMIT ?'
                % (", ".join(selected), message_table, order_column),
                (remaining_documents + 1,),
            )
        )
        if len(rows) > remaining_documents:
            raise AppleMailSourceError(
                "document_limit_exceeded",
                "Apple Mail source exceeds max_documents",
                {"max_documents": _integer(settings, "max_documents", 50000, 1, 200000)},
            )
        documents: List[Document] = []
        for row in rows:
            subject_value = _foreign_text(
                connection,
                tables,
                ("subjects", "subject"),
                row["subject"],
                ("subject", "value", "name"),
            )
            sender_value = _foreign_text(
                connection,
                tables,
                ("addresses", "address"),
                row["sender"],
                ("address", "email", "value"),
            )
            mailbox_value = _foreign_text(
                connection,
                tables,
                ("mailboxes", "mailbox"),
                row["mailbox"],
                ("name", "url", "path"),
            )
            subject = _redacted(subject_value, max_header_chars) or "(No subject)"
            sender = _redacted(sender_value, max_header_chars)
            recipients = _redacted(row["recipients"], max_header_chars)
            cc = _redacted(row["cc"], max_header_chars)
            message_id = _redacted(row["internet_message_id"], max_header_chars)
            snippet = _redacted(row["snippet"], max_header_chars)
            sent = _timestamp(row["date_sent"])
            received = _timestamp(row["date_received"]) or sent
            lines = ["Apple Mail message metadata", "Subject: %s" % subject]
            if sender:
                lines.append("From: %s" % sender)
            if recipients:
                lines.append("To: %s" % recipients)
            if cc:
                lines.append("Cc: %s" % cc)
            if snippet:
                lines.extend(["", snippet])
            content, _count = redact_secrets("\n".join(lines))
            fallback = "envelope:%s" % row["record_id"]
            source_uri = _source_uri(source_id, message_id, fallback)
            mailbox_hash = (
                _hash_identifier("mailbox", mailbox_value) if mailbox_value else ""
            )
            documents.append(
                Document(
                    source_type="apple_mail",
                    source_uri=source_uri,
                    title=subject,
                    content=content,
                    project="apple_mail",
                    session_id=mailbox_hash or _hash_identifier("mailbox", "unknown"),
                    created_at=sent,
                    modified_at=received,
                    metadata=_redact_value(
                        {
                            "platform": "macos-mail",
                            "adapter": "apple_mail_source",
                            "adapter_version": 1,
                            "access_mode": "read_only_snapshot"
                            if use_snapshot
                            else "immutable",
                            "source_instance": source_id,
                            "source_database": "MailData/Envelope Index",
                            "source_table": message_table,
                            "record_kind": "envelope_index",
                            "record_id_hash": _hash_identifier(
                                "envelope-row", row["record_id"]
                            ),
                            "message_id_hash": _hash_identifier(
                                "internet-message-id", message_id or fallback
                            ),
                            "from": sender,
                            "to": recipients,
                            "cc": cc,
                            "mailbox_hash": mailbox_hash,
                            "body_origin": "envelope_snippet" if snippet else "none",
                            "attachments": [],
                            "attachment_binary_indexed": False,
                        }
                    ),
                )
            )
        return documents, {
            "table": message_table,
            "documents": len(documents),
            "access_mode": "read_only_snapshot" if use_snapshot else "immutable",
        }
    except AppleMailSourceError:
        raise
    except (OSError, sqlite3.Error, ValueError) as error:
        status = _classify_source_error(error)
        if status == "read_error" and isinstance(error, sqlite3.Error):
            status = "schema_unsupported"
        raise AppleMailSourceError(status, "Envelope Index could not be read")
    finally:
        if connection is not None:
            connection.close()
        if temporary is not None:
            temporary.cleanup()


def _walk_emlx(roots: Sequence[Path], max_files: int) -> List[Path]:
    files: List[Path] = []
    for root in roots:
        try:
            if not root.exists():
                raise FileNotFoundError(str(root))
            if not root.is_dir():
                raise AppleMailSourceError(
                    "source_missing", "Configured Apple Mail root is unavailable"
                )

            def onerror(error: OSError) -> None:
                raise error

            for directory, _directories, names in os.walk(
                str(root), topdown=True, onerror=onerror, followlinks=False
            ):
                for name in names:
                    if not name.casefold().endswith(".emlx"):
                        continue
                    files.append(Path(directory) / name)
                    if len(files) > max_files:
                        raise AppleMailSourceError(
                            "file_limit_exceeded",
                            "Apple Mail source exceeds max_files_scanned",
                            {"max_files_scanned": max_files},
                        )
        except AppleMailSourceError:
            raise
        except OSError as error:
            raise AppleMailSourceError(
                _classify_source_error(error), "Apple Mail root could not be scanned"
            )
    return sorted(files, key=lambda item: str(item))


def _header(message: email.message.Message, name: str, limit: int) -> str:
    value = message.get(name, "")
    return _redacted(value, limit)


def _text_payload(
    part: email.message.Message, max_bytes: int, max_chars: int
) -> str:
    try:
        payload = part.get_payload(decode=True)
    except (LookupError, TypeError, ValueError):
        return ""
    if payload is None:
        raw = part.get_payload(decode=False)
        return _redacted(raw, max_chars) if isinstance(raw, str) else ""
    if len(payload) > max_bytes:
        return ""
    charset = part.get_content_charset() or "utf-8"
    try:
        text = payload.decode(charset, errors="replace")
    except (LookupError, UnicodeError):
        text = payload.decode("utf-8", errors="replace")
    if part.get_content_type().casefold() == "text/html":
        parser = _VisibleHTML(max_chars)
        try:
            parser.feed(text[: max_chars * 4])
            text = parser.text()
        except (ValueError, AssertionError):
            text = html.unescape(re.sub(r"<[^>]+>", " ", text))
    return _redacted(text, max_chars)


def _message_body(
    message: email.message.Message, max_body_bytes: int, max_text_chars: int
) -> Tuple[str, str]:
    plain: List[str] = []
    rich: List[str] = []
    parts = message.walk() if message.is_multipart() else [message]
    for part in parts:
        if part.is_multipart() or part.get_content_disposition() == "attachment":
            continue
        content_type = part.get_content_type().casefold()
        if content_type not in ("text/plain", "text/html"):
            continue
        text = _text_payload(part, max_body_bytes, max_text_chars)
        if text:
            (plain if content_type == "text/plain" else rich).append(text)
    selected = plain or rich
    origin = "text/plain" if plain else ("text/html" if rich else "none")
    return _redacted("\n\n".join(selected), max_text_chars), origin


def _attachment_inventory(
    message: email.message.Message, maximum: int, max_name_chars: int
) -> Tuple[List[Dict[str, Any]], bool]:
    attachments: List[Dict[str, Any]] = []
    for part in message.walk():
        filename = part.get_filename()
        disposition = part.get_content_disposition()
        if not filename and disposition != "attachment":
            continue
        attachments.append(
            {
                "name": _redacted(Path(str(filename or "attachment")).name, max_name_chars),
                "content_type": _redacted(part.get_content_type(), 160),
                "content_disposition": _redacted(disposition or "attachment", 80),
                "metadata_only": True,
            }
        )
        if len(attachments) > maximum:
            return attachments[:maximum], True
    return attachments, False


def _read_emlx_message(
    path: Path,
    settings: Dict[str, Any],
    source_id: str,
) -> Tuple[Document, int]:
    max_message_bytes = _integer(
        settings, "max_message_bytes", 25 * 1024 * 1024, 1024, 256 * 1024 * 1024
    )
    max_body_bytes = _integer(
        settings, "max_body_part_bytes", 10 * 1024 * 1024, 256, 64 * 1024 * 1024
    )
    max_text_chars = _integer(settings, "max_text_chars", 200000, 1, 1000000)
    max_header_chars = _integer(settings, "max_header_chars", 4096, 64, 32768)
    max_attachments = _integer(settings, "max_attachments_per_message", 100, 0, 1000)
    max_attachment_name_chars = _integer(
        settings, "max_attachment_name_chars", 512, 16, 4096
    )
    try:
        with path.open("rb") as handle:
            first_line = handle.readline(64)
            if len(first_line) >= 64 or not first_line.strip().isdigit():
                raise AppleMailSourceError(
                    "emlx_invalid", "Apple Mail message has an invalid length header"
                )
            declared_size = int(first_line.strip())
            if declared_size < 1 or declared_size > max_message_bytes:
                raise AppleMailSourceError(
                    "message_limit_exceeded",
                    "Apple Mail message exceeds max_message_bytes",
                    {"max_message_bytes": max_message_bytes},
                )
            raw_message = handle.read(declared_size)
            if len(raw_message) != declared_size:
                raise AppleMailSourceError(
                    "emlx_invalid", "Apple Mail message is truncated"
                )
    except AppleMailSourceError:
        raise
    except OSError as error:
        raise AppleMailSourceError(
            _classify_source_error(error), "Apple Mail message could not be read"
        )
    try:
        message = BytesParser(policy=policy.default).parsebytes(raw_message)
    except (LookupError, TypeError, ValueError) as error:
        raise AppleMailSourceError("emlx_invalid", "Apple Mail message could not be parsed")
    subject = _header(message, "Subject", max_header_chars) or "(No subject)"
    sender = _header(message, "From", max_header_chars)
    recipients = _header(message, "To", max_header_chars)
    cc = _header(message, "Cc", max_header_chars)
    date_header = _header(message, "Date", max_header_chars)
    message_id = _header(message, "Message-ID", max_header_chars)
    reply_to = _header(message, "Reply-To", max_header_chars)
    body, body_origin = _message_body(message, max_body_bytes, max_text_chars)
    attachments, attachments_truncated = _attachment_inventory(
        message, max_attachments, max_attachment_name_chars
    )
    fingerprint_material = "\n".join(
        [subject, sender, recipients, date_header, body[:4096]]
    )
    fallback = "emlx:%s" % _hash_identifier("content", fingerprint_material)
    source_uri = _source_uri(source_id, message_id, fallback)
    timestamp = _timestamp(date_header)
    lines = ["Apple Mail message", "Subject: %s" % subject]
    if sender:
        lines.append("From: %s" % sender)
    if recipients:
        lines.append("To: %s" % recipients)
    if cc:
        lines.append("Cc: %s" % cc)
    if reply_to:
        lines.append("Reply-To: %s" % reply_to)
    if date_header:
        lines.append("Date: %s" % date_header)
    if attachments:
        lines.append(
            "Attachments: %s"
            % ", ".join(attachment["name"] for attachment in attachments)
        )
    lines.extend(["", body or "[No visible message body]"])
    content, _count = redact_secrets("\n".join(lines))
    mailbox_hash = _hash_identifier("mailbox", path.parent.name)
    document = Document(
        source_type="apple_mail",
        source_uri=source_uri,
        title=subject,
        content=content,
        project="apple_mail",
        session_id=mailbox_hash,
        created_at=timestamp,
        modified_at=timestamp,
        metadata=_redact_value(
            {
                "platform": "macos-mail",
                "adapter": "apple_mail_source",
                "adapter_version": 1,
                "access_mode": "read_only_file",
                "source_instance": source_id,
                "source_database": "Mail emlx",
                "record_kind": "emlx",
                "record_id_hash": _hash_identifier("emlx-record", fallback),
                "message_id_hash": _hash_identifier(
                    "internet-message-id", message_id or fallback
                ),
                "from": sender,
                "to": recipients,
                "cc": cc,
                "reply_to": reply_to,
                "date_header": date_header,
                "mailbox_hash": mailbox_hash,
                "body_origin": body_origin,
                "body_chars": len(body),
                "message_bytes": declared_size,
                "attachments": attachments,
                "attachments_truncated": attachments_truncated,
                "attachment_payloads_decoded": False,
                "attachment_binary_indexed": False,
                "emlx_trailer_bytes_read": False,
            }
        ),
    )
    return document, declared_size


def _read_documents(settings: Dict[str, Any]) -> Tuple[List[Document], Dict[str, Any]]:
    max_documents = _integer(settings, "max_documents", 50000, 1, 200000)
    max_files = _integer(settings, "max_files_scanned", 200000, 1, 1000000)
    max_total_bytes = _integer(
        settings, "max_total_bytes", 2 * 1024 * 1024 * 1024, 1024, 16 * 1024 * 1024 * 1024
    )
    max_total_chars = _integer(
        settings, "max_total_chars", 200000000, 1, 1000000000
    )
    source_id = _source_id(settings)
    envelope_paths = _configured_paths(settings, "envelope_indexes")
    single_envelope = settings.get("envelope_index")
    if single_envelope is not None:
        envelope_paths.extend(
            _configured_paths({"value": single_envelope}, "value")
        )
    emlx_roots = _configured_paths(settings, "emlx_roots")
    if not envelope_paths and not emlx_roots:
        envelope_paths, emlx_roots = _default_sources()
    if not envelope_paths and not emlx_roots:
        raise AppleMailSourceError(
            "source_missing", "No Apple Mail source was discovered"
        )

    by_uri: Dict[str, Document] = {}
    envelope_diagnostics: List[Dict[str, Any]] = []
    for path in envelope_paths:
        remaining = max_documents - len(by_uri)
        if remaining <= 0:
            raise AppleMailSourceError(
                "document_limit_exceeded", "Apple Mail source exceeds max_documents"
            )
        documents, diagnostic = _envelope_documents(
            path, settings, source_id, remaining
        )
        envelope_diagnostics.append(diagnostic)
        for document in documents:
            by_uri.setdefault(document.source_uri, document)

    emlx_files = _walk_emlx(emlx_roots, max_files) if emlx_roots else []
    total_bytes = 0
    total_chars = sum(len(document.content) for document in by_uri.values())
    for path in emlx_files:
        document, message_bytes = _read_emlx_message(path, settings, source_id)
        total_bytes += message_bytes
        if total_bytes > max_total_bytes:
            raise AppleMailSourceError(
                "content_limit_exceeded",
                "Apple Mail source exceeds max_total_bytes",
                {"max_total_bytes": max_total_bytes},
            )
        previous = by_uri.get(document.source_uri)
        if previous is not None:
            total_chars -= len(previous.content)
        by_uri[document.source_uri] = document
        if len(by_uri) > max_documents:
            raise AppleMailSourceError(
                "document_limit_exceeded",
                "Apple Mail source exceeds max_documents",
                {"max_documents": max_documents},
            )
        total_chars += len(document.content)
        if total_chars > max_total_chars:
            raise AppleMailSourceError(
                "content_limit_exceeded",
                "Apple Mail source exceeds max_total_chars",
                {"max_total_chars": max_total_chars},
            )
    documents = sorted(
        by_uri.values(),
        key=lambda item: (
            -(item.modified_at or item.created_at or 0.0),
            item.source_uri,
        ),
    )
    diagnostics = {
        "status": "ok",
        "source_type": "apple_mail",
        "source_instance": source_id,
        "documents": len(documents),
        "envelope_indexes": len(envelope_paths),
        "emlx_files": len(emlx_files),
        "message_bytes_read": total_bytes,
        "total_chars": total_chars,
        "attachment_binary_indexed": False,
        "envelope_schemas": envelope_diagnostics,
    }
    return documents, diagnostics


def diagnose_apple_mail(config: Dict[str, Any]) -> Dict[str, Any]:
    """Return path-free TCC, schema, limit, and source health diagnostics."""
    try:
        _documents, diagnostics = _read_documents(_settings(config))
        return diagnostics
    except AppleMailSourceError as error:
        return dict(
            {
                "status": error.status,
                "source_type": "apple_mail",
                "error_type": error.__class__.__name__,
                "message": str(error).split(": ", 1)[-1],
            },
            **{
                key: value
                for key, value in error.diagnostics.items()
                if key != "status"
            },
        )


def iter_apple_mail(config: Dict[str, Any]) -> Iterator[Document]:
    """Yield a bounded, all-or-nothing snapshot of Apple Mail messages."""
    documents, _diagnostics = _read_documents(_settings(config))
    yield from documents

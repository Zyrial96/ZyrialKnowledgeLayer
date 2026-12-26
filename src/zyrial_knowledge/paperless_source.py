"""Read-only Paperless-ngx source streamed from a remote Docker container.

The adapter sends a fixed Python standard-library program over SSH.  That
program opens Paperless' SQLite database with ``mode=ro`` and ``query_only``,
then emits bounded JSONL records.  No media files or database copies cross the
connection.
"""

import base64
import datetime
import json
import queue
import re
import subprocess
import threading
from typing import Any, Dict, Iterator, List, Optional, Tuple
from urllib.parse import quote

from .models import Document
from .redact import redact_secrets


SAFE_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$")
SAFE_USER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SAFE_CONTAINER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
SAFE_PROGRAM = re.compile(r"^(?:/[-A-Za-z0-9._]+)+$|^[A-Za-z0-9][A-Za-z0-9._-]*$")
SAFE_INSTANCE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$")


REMOTE_PAPERLESS_PROGRAM = r'''
import base64
import json
import sqlite3
import sys

CONFIG = json.loads(base64.b64decode("__CONFIG_B64__").decode("utf-8"))
DATABASE = CONFIG["database"]
MAX_DOCUMENTS = int(CONFIG["max_documents"])
MAX_TEXT_CHARS = int(CONFIG["max_text_chars"])
MAX_RECORD_BYTES = int(CONFIG["max_record_bytes"])
MAX_TOTAL_BYTES = int(CONFIG["max_total_bytes"])
MAX_TAGS = int(CONFIG["max_tags"])
PAGE_SIZE = int(CONFIG["page_size"])
AFTER_ID = int(CONFIG["after_id"])
SNAPSHOT_MAX_ID = int(CONFIG["snapshot_max_id"])
TOTAL_BYTES = 0


def clean(value, limit):
    return " ".join(str(value or "").replace("\x00", "").split())[:limit]


def encode_record(record):
    value = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
    return value.encode("utf-8")


def bounded_record(record):
    encoded = encode_record(record)
    if len(encoded) <= MAX_RECORD_BYTES:
        return encoded
    content = str(record.get("content") or "")
    low = 0
    high = len(content)
    best = None
    while low <= high:
        middle = (low + high) // 2
        candidate = dict(record)
        candidate["content"] = content[:middle]
        candidate["content_truncated"] = True
        candidate_encoded = encode_record(candidate)
        if len(candidate_encoded) <= MAX_RECORD_BYTES:
            best = candidate_encoded
            low = middle + 1
        else:
            high = middle - 1
    return best


def emit(record):
    global TOTAL_BYTES
    encoded = bounded_record(record)
    if encoded is None:
        return False
    if TOTAL_BYTES + len(encoded) > MAX_TOTAL_BYTES:
        return False
    sys.stdout.buffer.write(encoded)
    sys.stdout.buffer.flush()
    TOTAL_BYTES += len(encoded)
    return True


def table_columns(connection, table):
    return {row[1] for row in connection.execute('PRAGMA table_info("' + table + '")')}


connection = None
try:
    connection = sqlite3.connect(
        "file:" + DATABASE + "?mode=ro", uri=True, timeout=5.0
    )
    connection.execute("PRAGMA query_only=ON")
    connection.execute("PRAGMA trusted_schema=OFF")
    required = {
        "documents_document": {
            "id", "title", "content", "created", "modified", "added",
            "original_filename", "correspondent_id", "document_type_id", "deleted_at"
        },
        "documents_correspondent": {"id", "name"},
        "documents_documenttype": {"id", "name"},
        "documents_tag": {"id", "name"},
        "documents_document_tags": {"document_id", "tag_id"},
    }
    for table, columns in required.items():
        if not columns.issubset(table_columns(connection, table)):
            raise RuntimeError("unsupported_paperless_schema:" + table)

    if SNAPSHOT_MAX_ID <= 0:
        SNAPSHOT_MAX_ID = int(
            connection.execute(
                "SELECT COALESCE(MAX(id), 0) FROM documents_document "
                "WHERE deleted_at IS NULL"
            ).fetchone()[0]
        )
    active_count = connection.execute(
        "SELECT COUNT(*) FROM documents_document "
        "WHERE deleted_at IS NULL AND id <= ?",
        (SNAPSHOT_MAX_ID,),
    ).fetchone()[0]
    if int(active_count) > MAX_DOCUMENTS:
        emit({"_fatal": "document_limit_exceeded", "count": int(active_count)})
        raise SystemExit(4)

    query = """
        SELECT d.id, d.title, d.content, d.created, d.modified, d.added,
               d.original_filename, c.name, dt.name
        FROM documents_document AS d
        LEFT JOIN documents_correspondent AS c ON c.id = d.correspondent_id
        LEFT JOIN documents_documenttype AS dt ON dt.id = d.document_type_id
        WHERE d.deleted_at IS NULL AND d.id > ? AND d.id <= ?
        ORDER BY d.id
        LIMIT ?
    """
    rows = list(
        connection.execute(
            query,
            (AFTER_ID, SNAPSHOT_MAX_ID, PAGE_SIZE + 1),
        )
    )
    has_more = len(rows) > PAGE_SIZE
    page_rows = rows[:PAGE_SIZE]
    emitted = 0
    emitted_records = 0
    for row in page_rows:
        document_id = int(row[0])
        tag_values = [
            clean(tag_row[0], 256)
            for tag_row in connection.execute(
                "SELECT t.name FROM documents_document_tags AS link "
                "JOIN documents_tag AS t ON t.id = link.tag_id "
                "WHERE link.document_id = ? ORDER BY t.name, t.id LIMIT ?",
                (document_id, MAX_TAGS + 1),
            )
        ]
        tags = tag_values[:MAX_TAGS]
        raw_content = str(row[2] or "").replace("\x00", "")
        content_parts = max(1, (len(raw_content) + MAX_TEXT_CHARS - 1) // MAX_TEXT_CHARS)
        for content_part in range(content_parts):
            start = content_part * MAX_TEXT_CHARS
            record = {
                "id": document_id,
                "title": clean(row[1], 512) or "Paperless document %d" % document_id,
                "content": raw_content[start:start + MAX_TEXT_CHARS],
                "content_truncated": False,
                "content_part": content_part + 1,
                "content_parts": content_parts,
                "created": clean(row[3], 64),
                "modified": clean(row[4], 64),
                "added": clean(row[5], 64),
                "original_filename": clean(row[6], 2048),
                "correspondent": clean(row[7], 512),
                "document_type": clean(row[8], 512),
                "tags": tags,
                "tags_truncated": len(tag_values) > MAX_TAGS,
            }
            if not emit(record):
                emit({"_fatal": "output_limit_exceeded", "id": document_id})
                raise SystemExit(5)
            emitted_records += 1
        emitted += 1
    next_after_id = int(page_rows[-1][0]) if page_rows else AFTER_ID
    if not emit({
        "_complete": True,
        "documents": emitted,
        "records": emitted_records,
        "after_id": AFTER_ID,
        "next_after_id": next_after_id,
        "has_more": has_more,
        "snapshot_max_id": SNAPSHOT_MAX_ID,
        "total_documents": int(active_count),
    }):
        raise SystemExit(5)
except SystemExit:
    raise
except Exception as error:
    emit({"_fatal": "paperless_read_failed", "error_type": error.__class__.__name__})
    raise SystemExit(3)
finally:
    if connection is not None:
        connection.close()
'''


def _integer(
    settings: Dict[str, Any], key: str, default: int, minimum: int, maximum: int
) -> int:
    try:
        value = int(settings.get(key, default))
    except (TypeError, ValueError):
        raise ValueError("%s must be an integer" % key)
    if value < minimum or value > maximum:
        raise ValueError("%s must be between %d and %d" % (key, minimum, maximum))
    return value


def _settings(config: Dict[str, Any]) -> Dict[str, Any]:
    value: Any = config
    if "host" not in value:
        value = config.get("paperless") or config.get("paperless_ngx") or value
    if not isinstance(value, dict):
        raise ValueError("Paperless configuration must be an object")
    return value


def _remote_program(
    settings: Dict[str, Any],
    after_id: int = 0,
    snapshot_max_id: int = 0,
) -> str:
    database = settings.get("database", "/usr/src/paperless/data/db.sqlite3")
    if (
        not isinstance(database, str)
        or not database.startswith("/")
        or "\x00" in database
        or len(database) > 4096
    ):
        raise ValueError("Paperless database path is invalid")
    if after_id < 0 or snapshot_max_id < 0:
        raise ValueError("Paperless pagination cursor is invalid")
    remote = {
        "database": database,
        "max_documents": _integer(settings, "max_documents", 10000, 1, 1000000),
        "max_text_chars": _integer(
            settings, "max_text_chars", 250000, 256, 10000000
        ),
        "max_record_bytes": _integer(
            settings, "max_record_bytes", 1048576, 4096, 16777216
        ),
        "max_total_bytes": _integer(
            settings, "max_total_bytes", 268435456, 1048576, 2147483648
        ),
        "max_tags": _integer(settings, "max_tags", 500, 1, 10000),
        "page_size": _integer(settings, "page_size", 100, 1, 1000),
        "after_id": after_id,
        "snapshot_max_id": snapshot_max_id,
    }
    encoded = base64.b64encode(
        json.dumps(remote, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    return REMOTE_PAPERLESS_PROGRAM.replace("__CONFIG_B64__", encoded)


def _timestamp(value: Any) -> Optional[float]:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=datetime.timezone.utc)
        return float(parsed.timestamp())
    except (TypeError, ValueError, OverflowError):
        return None


def _safe_stderr(value: str) -> str:
    compact = re.sub(r"\s+", " ", value or "").strip()[:500]
    redacted, _count = redact_secrets(compact)
    return redacted


def _redacted(value: Any) -> str:
    redacted, _count = redact_secrets(str(value or ""))
    return redacted


def _source_uri(
    instance: str, document_id: int, content_part: int = 1, content_parts: int = 1
) -> str:
    value = "paperless://%s/documents/%d" % (
        quote(instance.casefold(), safe="-._~"),
        document_id,
    )
    if content_parts > 1:
        value += "/parts/%d" % content_part
    return value


class _PaperlessPageError(RuntimeError):
    def __init__(self, message: str, partial: bool = False) -> None:
        super().__init__(message)
        self.partial = partial


def _close_pipe(pipe: Any) -> None:
    if pipe is None or getattr(pipe, "closed", False):
        return
    try:
        pipe.close()
    except OSError:
        pass


def _stop_process(process: Any) -> None:
    try:
        process.kill()
    except OSError:
        pass
    for pipe in (process.stdin, process.stdout, process.stderr):
        _close_pipe(pipe)
    try:
        process.wait(timeout=5)
    except (OSError, subprocess.SubprocessError):
        pass


def _read_remote_page(
    command: List[str],
    remote_program: str,
    read_timeout: int,
    wait_timeout: int,
    max_record_bytes: int,
    max_total_bytes: int,
) -> List[Dict[str, Any]]:
    """Read one complete remote page before returning any records to the caller."""
    try:
        process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
    except OSError as error:
        raise _PaperlessPageError(
            "Could not start Paperless transport (%s)" % error.__class__.__name__
        )
    if process.stdin is None or process.stdout is None:
        _stop_process(process)
        raise _PaperlessPageError("Paperless transport did not provide streaming pipes")

    events: "queue.Queue[Tuple[str, Any]]" = queue.Queue(maxsize=256)
    records: List[Dict[str, Any]] = []
    output_bytes = 0

    def read_stdout() -> None:
        try:
            for line in process.stdout:
                events.put(("line", line))
        except (OSError, ValueError) as error:
            events.put(("reader_error", error.__class__.__name__))
        finally:
            events.put(("eof", None))

    def drain_stderr() -> None:
        if process.stderr is None:
            return
        try:
            while process.stderr.read(4096):
                pass
        except (OSError, ValueError):
            pass

    stdout_thread = threading.Thread(target=read_stdout, daemon=True)
    stderr_thread = threading.Thread(target=drain_stderr, daemon=True)
    stdout_thread.start()
    stderr_thread.start()
    finished = False
    try:
        try:
            process.stdin.write(remote_program)
            process.stdin.close()
        except (BrokenPipeError, OSError) as error:
            raise _PaperlessPageError(
                "Paperless transport closed during parser startup (%s)"
                % error.__class__.__name__
            )

        while True:
            try:
                event, value = events.get(timeout=read_timeout)
            except queue.Empty:
                raise _PaperlessPageError(
                    "Paperless transport idle timeout",
                    partial=bool(records),
                )
            if event == "eof":
                break
            if event == "reader_error":
                raise _PaperlessPageError(
                    "Paperless transport read failed (%s)" % value,
                    partial=bool(records),
                )
            line = value
            line_bytes = len(line.encode("utf-8", errors="replace"))
            output_bytes += line_bytes
            if line_bytes > max_record_bytes + 1:
                raise _PaperlessPageError(
                    "Paperless transport returned an oversized record",
                    partial=bool(records),
                )
            if output_bytes > max_total_bytes:
                raise _PaperlessPageError(
                    "Paperless transport exceeded the page byte limit",
                    partial=bool(records),
                )
            try:
                record = json.loads(line)
            except (TypeError, json.JSONDecodeError):
                continue
            if isinstance(record, dict):
                records.append(record)

        try:
            return_code = process.wait(timeout=wait_timeout)
        except subprocess.TimeoutExpired:
            raise _PaperlessPageError(
                "Paperless transport process timeout",
                partial=bool(records),
            )
        if return_code:
            raise _PaperlessPageError(
                "Paperless transport failed with exit code %d" % return_code,
                partial=any(record.get("id") is not None for record in records),
            )
        finished = True
        return records
    finally:
        if not finished:
            _stop_process(process)
        else:
            for pipe in (process.stdout, process.stderr):
                _close_pipe(pipe)
        stdout_thread.join(timeout=1)
        stderr_thread.join(timeout=1)


def _validated_page(
    records: List[Dict[str, Any]],
    after_id: int,
    expected_snapshot_max_id: int,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    data_records = [
        record
        for record in records
        if record.get("_complete") is not True and not record.get("_fatal")
    ]
    partial = bool(data_records)
    if any(record.get("_fatal") for record in records):
        raise _PaperlessPageError("Paperless remote parser failed", partial=partial)
    completions = [
        (index, record)
        for index, record in enumerate(records)
        if record.get("_complete") is True
    ]
    if len(completions) != 1 or completions[0][0] != len(records) - 1:
        raise _PaperlessPageError(
            "Paperless transport returned an incomplete page",
            partial=partial,
        )
    completion = completions[0][1]
    try:
        declared_records = int(completion.get("records"))
        declared_documents = int(completion.get("documents"))
        declared_after_id = int(completion.get("after_id"))
        next_after_id = int(completion.get("next_after_id"))
        snapshot_max_id = int(completion.get("snapshot_max_id"))
        total_documents = int(completion.get("total_documents"))
    except (TypeError, ValueError):
        raise _PaperlessPageError(
            "Paperless transport returned invalid page metadata",
            partial=partial,
        )
    if (
        declared_records != len(data_records)
        or declared_after_id != after_id
        or snapshot_max_id < 0
        or total_documents < 0
        or not isinstance(completion.get("has_more"), bool)
    ):
        raise _PaperlessPageError(
            "Paperless transport page validation failed",
            partial=partial,
        )
    if expected_snapshot_max_id and snapshot_max_id != expected_snapshot_max_id:
        raise _PaperlessPageError(
            "Paperless snapshot changed during pagination",
            partial=partial,
        )

    document_parts: Dict[int, List[int]] = {}
    expected_parts: Dict[int, int] = {}
    ordered_ids: List[int] = []
    for record in data_records:
        try:
            document_id = int(record.get("id"))
            content_part = int(record.get("content_part", 1))
            content_parts = int(record.get("content_parts", 1))
        except (TypeError, ValueError):
            raise _PaperlessPageError(
                "Paperless transport returned an invalid document record",
                partial=True,
            )
        if (
            document_id <= after_id
            or document_id > snapshot_max_id
            or content_part < 1
            or content_parts < 1
            or content_part > content_parts
            or not isinstance(record.get("content"), str)
            or bool(record.get("content_truncated"))
        ):
            raise _PaperlessPageError(
                "Paperless document page validation failed",
                partial=True,
            )
        ordered_ids.append(document_id)
        document_parts.setdefault(document_id, []).append(content_part)
        if document_id in expected_parts and expected_parts[document_id] != content_parts:
            raise _PaperlessPageError(
                "Paperless document segmentation changed within a page",
                partial=True,
            )
        expected_parts[document_id] = content_parts

    if ordered_ids != sorted(ordered_ids):
        raise _PaperlessPageError(
            "Paperless document page is not ordered",
            partial=partial,
        )
    for document_id, parts in document_parts.items():
        if parts != list(range(1, expected_parts[document_id] + 1)):
            raise _PaperlessPageError(
                "Paperless document page has incomplete segments",
                partial=True,
            )
    if declared_documents != len(document_parts):
        raise _PaperlessPageError(
            "Paperless document count does not match page contents",
            partial=partial,
        )
    expected_next_id = ordered_ids[-1] if ordered_ids else after_id
    if next_after_id != expected_next_id:
        raise _PaperlessPageError(
            "Paperless pagination cursor validation failed",
            partial=partial,
        )
    if completion["has_more"] and not document_parts:
        raise _PaperlessPageError(
            "Paperless pagination made no progress",
            partial=partial,
        )
    return data_records, completion


def _document_from_record(instance: str, record: Dict[str, Any]) -> Document:
    document_id = int(record["id"])
    content_part = int(record.get("content_part", 1))
    content_parts = int(record.get("content_parts", 1))
    tags = record.get("tags")
    if not isinstance(tags, list):
        tags = []
    redacted_tags: List[str] = [_redacted(value) for value in tags]
    title = _redacted(record.get("title")) or "Paperless document %d" % document_id
    correspondent = _redacted(record.get("correspondent"))
    document_type = _redacted(record.get("document_type"))
    created = _redacted(record.get("created"))
    modified = _redacted(record.get("modified"))
    added = _redacted(record.get("added"))
    original_filename = _redacted(record.get("original_filename"))
    searchable = ["Paperless document", "Title: " + title]
    if correspondent:
        searchable.append("Correspondent: " + correspondent)
    if document_type:
        searchable.append("Document type: " + document_type)
    if redacted_tags:
        searchable.append("Tags: " + ", ".join(redacted_tags))
    if created:
        searchable.append("Created: " + created)
    if modified:
        searchable.append("Modified: " + modified)
    if original_filename:
        searchable.append("Original filename: " + original_filename)
    safe_ocr = _redacted(record["content"]).strip()
    if safe_ocr:
        searchable.extend(["", "OCR content:", safe_ocr])
    display_title = title
    if content_parts > 1:
        display_title = "%s (Teil %d/%d)" % (title, content_part, content_parts)
    return Document(
        source_type="paperless",
        source_uri=_source_uri(instance, document_id, content_part, content_parts),
        title=display_title,
        content="\n".join(searchable),
        project="paperless",
        session_id=str(document_id),
        created_at=_timestamp(record.get("created")),
        modified_at=_timestamp(record.get("modified")),
        metadata={
            "platform": "paperless-ngx",
            "paperless_id": document_id,
            "content_part": content_part,
            "content_parts": content_parts,
            "correspondent": correspondent,
            "document_type": document_type,
            "tags": redacted_tags,
            "created": created,
            "modified": modified,
            "added": added,
            "original_filename": original_filename,
            "content_truncated": False,
            "tags_truncated": bool(record.get("tags_truncated")),
        },
    )


def iter_paperless_documents(config: Dict[str, Any]) -> Iterator[Document]:
    """Yield validated Paperless pages without an open transport during embedding."""
    settings = _settings(config)
    host = str(settings.get("host") or "")
    user = str(settings.get("user") or "")
    container = str(settings.get("container", "paperless-ngx"))
    python_program = str(settings.get("python", "python3"))
    instance = str(settings.get("instance") or host)
    if not SAFE_HOST.fullmatch(host):
        raise ValueError("Paperless host is missing or invalid")
    if user and not SAFE_USER.fullmatch(user):
        raise ValueError("Paperless SSH user is invalid")
    if not SAFE_CONTAINER.fullmatch(container):
        raise ValueError("Paperless container name is invalid")
    if not SAFE_PROGRAM.fullmatch(python_program):
        raise ValueError("Paperless Python executable is invalid")
    if not SAFE_INSTANCE.fullmatch(instance):
        raise ValueError("Paperless instance name is invalid")

    connect_timeout = _integer(settings, "connect_timeout", 10, 1, 120)
    wait_timeout = _integer(settings, "wait_timeout", 120, 1, 3600)
    read_timeout = _integer(
        settings, "read_timeout", wait_timeout, 1, 3600
    )
    max_record_bytes = _integer(
        settings, "max_record_bytes", 1048576, 4096, 16777216
    )
    max_total_bytes = _integer(
        settings, "max_total_bytes", 268435456, 1048576, 2147483648
    )
    _integer(settings, "page_size", 100, 1, 1000)
    fail_soft = bool(settings.get("fail_soft", True))
    destination = "%s@%s" % (user, host) if user else host
    command = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "ConnectTimeout=%d" % connect_timeout,
    ]
    if settings.get("port") is not None:
        command.extend(["-p", str(_integer(settings, "port", 22, 1, 65535))])
    command.extend(
        ["--", destination, "docker", "exec", "-i", container, python_program, "-"]
    )

    after_id = 0
    snapshot_max_id = 0
    expected_total: Optional[int] = None
    seen_documents = 0
    emitted = 0
    while True:
        remote_program = _remote_program(settings, after_id, snapshot_max_id)
        try:
            raw_records = _read_remote_page(
                command,
                remote_program,
                read_timeout,
                wait_timeout,
                max_record_bytes,
                max_total_bytes,
            )
            page_records, completion = _validated_page(
                raw_records,
                after_id,
                snapshot_max_id,
            )
        except _PaperlessPageError as error:
            if not emitted and fail_soft and not error.partial:
                return
            raise RuntimeError(str(error))

        page_snapshot_max_id = int(completion["snapshot_max_id"])
        page_total = int(completion["total_documents"])
        if expected_total is None:
            expected_total = page_total
            snapshot_max_id = page_snapshot_max_id
        elif page_total != expected_total:
            raise RuntimeError("Paperless snapshot document count changed")
        page_document_count = int(completion["documents"])
        seen_documents += page_document_count
        has_more = bool(completion["has_more"])
        next_after_id = int(completion["next_after_id"])

        # The transport is closed and the page is complete before the first
        # document reaches the potentially slow embedding consumer.
        for record in page_records:
            yield _document_from_record(instance, record)
            emitted += 1

        if not has_more:
            if expected_total is None or seen_documents != expected_total:
                raise RuntimeError("Paperless snapshot is incomplete")
            return
        after_id = next_after_id

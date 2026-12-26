"""Read-only, privacy-filtered Apple Safari history source for macOS.

Safari stores browsing history in a SQLite ``History.db`` database.  This
adapter opens configured databases with SQLite's immutable read-only mode,
validates a small allow-list of known schema variants, and emits bounded
UTC-day/domain aggregates.  It never returns profile paths or unsanitized
URLs.
"""

import datetime
import hashlib
import math
import re
import sqlite3
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Set, Tuple
from urllib.parse import quote

from .external_sources import _safe_url
from .models import Document
from .redact import redact_secrets


APPLE_EPOCH_OFFSET_SECONDS = 978307200
MAX_DATABASES = 32
IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

ITEM_TABLES = ("history_items", "items")
VISIT_TABLES = ("history_visits", "visits")
ITEM_ID_COLUMNS = ("id", "history_item_id", "item_id")
URL_COLUMNS = ("url", "address", "uri")
VISIT_ITEM_COLUMNS = ("history_item", "history_item_id", "item_id", "url_id")
VISIT_TIME_COLUMNS = (
    "visit_time",
    "visit_timestamp",
    "visit_date",
    "timestamp",
    "date",
    "time",
)
TITLE_COLUMNS = ("title", "page_title")


class SafariHistoryError(RuntimeError):
    """A safe, path-free diagnostic for a fail-closed Safari source."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        RuntimeError.__init__(self, "%s: %s" % (code, message))


def _integer(
    settings: Dict[str, Any], key: str, default: int, minimum: int, maximum: int
) -> int:
    try:
        value = int(settings.get(key, default))
    except (TypeError, ValueError):
        raise ValueError("%s must be an integer" % key)
    if value < minimum or value > maximum:
        raise ValueError(
            "%s must be between %d and %d" % (key, minimum, maximum)
        )
    return value


def _settings(config: Dict[str, Any]) -> Dict[str, Any]:
    value: Any = config
    if not any(
        key in value for key in ("path", "database_path", "database_paths", "databases")
    ):
        value = (
            config.get("apple_safari_history")
            or config.get("safari_history")
            or value
        )
    if not isinstance(value, dict):
        raise ValueError("Apple Safari History configuration must be an object")
    return value


def _profile_fingerprint(identity: str) -> str:
    digest = hashlib.sha256(
        ("zyrial-knowledge:safari-profile:v1\x00" + identity).encode("utf-8")
    ).hexdigest()
    return digest[:20]


def _database_entries(settings: Dict[str, Any]) -> List[Tuple[Path, str]]:
    configured: Any = settings.get("database_paths")
    if configured is None:
        configured = settings.get("databases")
    if configured is None:
        configured = settings.get("database_path")
    if configured is None:
        configured = settings.get("path")
    if configured is None:
        configured = str(Path.home() / "Library" / "Safari" / "History.db")
    if isinstance(configured, (str, dict)) or not isinstance(configured, list):
        configured = [configured]
    if len(configured) > MAX_DATABASES:
        raise ValueError("at most %d Safari databases may be configured" % MAX_DATABASES)

    entries: List[Tuple[Path, str]] = []
    seen_profiles: Set[str] = set()
    for item in configured:
        path_value: Any = item
        stable_identity = ""
        if isinstance(item, dict):
            path_value = item.get("path") or item.get("database_path")
            identity_value = (
                item.get("profile_id") or item.get("profile") or item.get("name")
            )
            if identity_value is not None:
                stable_identity = str(identity_value)
        if not isinstance(path_value, str) or not path_value or "\x00" in path_value:
            raise ValueError("each Safari database must have a valid path")
        if "\x00" in stable_identity or len(stable_identity) > 256:
            raise ValueError("Safari profile identifiers must be at most 256 characters")
        path = Path(path_value).expanduser()
        identity = (
            "configured:" + stable_identity
            if stable_identity
            else "path:" + str(path.absolute())
        )
        profile_id = _profile_fingerprint(identity)
        if profile_id in seen_profiles:
            raise ValueError("Safari profile identifiers must be unique")
        seen_profiles.add(profile_id)
        entries.append((path, profile_id))
    return entries


def _safe_identifier(value: str) -> str:
    if not IDENTIFIER.fullmatch(value):
        raise SafariHistoryError(
            "safari_history_unsupported_schema",
            "Safari History.db contains an unsupported schema",
        )
    return '"%s"' % value


def _table_columns(connection: sqlite3.Connection, table: str) -> Set[str]:
    quoted = _safe_identifier(table)
    return {
        str(row[1])
        for row in connection.execute("PRAGMA table_info(%s)" % quoted)
        if len(row) > 1 and isinstance(row[1], str)
    }


def _first(columns: Set[str], candidates: Sequence[str]) -> Optional[str]:
    for candidate in candidates:
        if candidate in columns:
            return candidate
    return None


def _detect_schema(connection: sqlite3.Connection) -> Dict[str, str]:
    tables = {
        str(row[0])
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        )
        if row and isinstance(row[0], str)
    }
    for item_table in ITEM_TABLES:
        if item_table not in tables:
            continue
        item_columns = _table_columns(connection, item_table)
        item_id = _first(item_columns, ITEM_ID_COLUMNS)
        url = _first(item_columns, URL_COLUMNS)
        if item_id is None or url is None:
            continue
        for visit_table in VISIT_TABLES:
            if visit_table not in tables:
                continue
            visit_columns = _table_columns(connection, visit_table)
            visit_item = _first(visit_columns, VISIT_ITEM_COLUMNS)
            visit_time = _first(visit_columns, VISIT_TIME_COLUMNS)
            if visit_item is None or visit_time is None:
                continue
            schema = {
                "variant": (
                    "safari-history-current"
                    if item_table == "history_items"
                    and visit_table == "history_visits"
                    else "safari-history-legacy"
                ),
                "item_table": item_table,
                "visit_table": visit_table,
                "item_id": item_id,
                "url": url,
                "visit_item": visit_item,
                "visit_time": visit_time,
            }
            visit_title = _first(visit_columns, TITLE_COLUMNS)
            item_title = _first(item_columns, TITLE_COLUMNS)
            if visit_title is not None:
                schema["visit_title"] = visit_title
            if item_title is not None:
                schema["item_title"] = item_title
            return schema
    raise SafariHistoryError(
        "safari_history_unsupported_schema",
        "Safari History.db contains an unsupported schema",
    )


def _apple_timestamp(value: Any) -> Optional[float]:
    try:
        timestamp = float(value) + APPLE_EPOCH_OFFSET_SECONDS
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(timestamp) or timestamp < 0 or timestamp > 253402300799:
        return None
    return timestamp


def _source_uri(profile_id: str, day: str, domain: str) -> str:
    return "browser-history://safari/%s/%s/%s" % (
        profile_id,
        day,
        quote(domain, safe="-._"),
    )


def _diagnostic_for_open(error: BaseException) -> SafariHistoryError:
    if isinstance(error, PermissionError):
        return SafariHistoryError(
            "safari_history_access_denied",
            "macOS denied access to Safari History.db; grant Full Disk Access "
            "to the calling application",
        )
    if isinstance(error, FileNotFoundError):
        return SafariHistoryError(
            "safari_history_database_missing",
            "the configured Safari History.db was not found",
        )
    detail = str(error).casefold()
    if any(
        marker in detail
        for marker in (
            "authorization denied",
            "not authorized",
            "operation not permitted",
            "permission denied",
            "unable to open database file",
        )
    ):
        return SafariHistoryError(
            "safari_history_access_denied",
            "macOS denied access to Safari History.db; grant Full Disk Access "
            "to the calling application",
        )
    return SafariHistoryError(
        "safari_history_database_invalid",
        "Safari History.db could not be opened as a read-only SQLite database",
    )


def _diagnostic_for_read(error: BaseException) -> SafariHistoryError:
    if isinstance(error, SafariHistoryError):
        return error
    detail = str(error).casefold()
    if any(
        marker in detail
        for marker in (
            "authorization denied",
            "not authorized",
            "operation not permitted",
            "permission denied",
        )
    ):
        return SafariHistoryError(
            "safari_history_access_denied",
            "macOS denied access while reading Safari History.db; grant Full "
            "Disk Access to the calling application",
        )
    if "not a database" in detail or "malformed" in detail:
        return SafariHistoryError(
            "safari_history_database_invalid",
            "Safari History.db is not a valid readable SQLite database",
        )
    return SafariHistoryError(
        "safari_history_read_failed",
        "Safari History.db could not be read safely",
    )


def _select_query(schema: Dict[str, str]) -> str:
    item_table = _safe_identifier(schema["item_table"])
    visit_table = _safe_identifier(schema["visit_table"])
    item_id = _safe_identifier(schema["item_id"])
    url = _safe_identifier(schema["url"])
    visit_item = _safe_identifier(schema["visit_item"])
    visit_time = _safe_identifier(schema["visit_time"])

    title_expressions = []
    if "visit_title" in schema:
        title_expressions.append("v.%s" % _safe_identifier(schema["visit_title"]))
    if "item_title" in schema:
        title_expressions.append("i.%s" % _safe_identifier(schema["item_title"]))
    title_expressions.append("''")
    title = "COALESCE(%s)" % ", ".join(title_expressions)
    return (
        "SELECT i.%s, %s, v.%s "
        "FROM %s AS v JOIN %s AS i ON i.%s = v.%s "
        "WHERE v.%s >= ? ORDER BY v.%s DESC LIMIT ?"
        % (
            url,
            title,
            visit_time,
            visit_table,
            item_table,
            item_id,
            visit_item,
            visit_time,
            visit_time,
        )
    )


def _documents_from_groups(
    groups: Dict[Tuple[str, str], Dict[str, Any]],
    profile_id: str,
    schema: Dict[str, str],
    max_documents: int,
    max_pages_per_document: int,
    days: int,
) -> List[Document]:
    documents = []
    for day, domain in sorted(groups, reverse=True)[:max_documents]:
        group = groups[(day, domain)]
        pages = sorted(
            group["pages"].items(),
            key=lambda item: (-int(item[1]), item[0][0], item[0][1]),
        )
        lines = [
            "Apple Safari browser history aggregate",
            "Date (UTC): %s" % day,
            "Domain: %s" % domain,
            "Visits: %d" % int(group["visits"]),
            "Pages:",
        ]
        for (url, title), visit_count in pages[:max_pages_per_document]:
            lines.append("- %dx %s - %s" % (visit_count, title, url))
        if len(pages) > max_pages_per_document:
            lines.append(
                "- %d additional sanitized page(s) omitted"
                % (len(pages) - max_pages_per_document)
            )
        content, _count = redact_secrets("\n".join(lines))
        documents.append(
            Document(
                source_type="browser_history",
                source_uri=_source_uri(profile_id, day, domain),
                title="Safari history: %s on %s" % (domain, day),
                content=content,
                project="browser_history",
                session_id=day,
                created_at=float(group["oldest"]),
                modified_at=float(group["newest"]),
                metadata={
                    "adapter": "apple_safari_history",
                    "platform": "macos",
                    "browser": "safari",
                    "profile_id": profile_id,
                    "database": "History.db",
                    "schema_variant": schema["variant"],
                    "item_table": schema["item_table"],
                    "visit_table": schema["visit_table"],
                    "access_mode": "sqlite_immutable_read_only",
                    "timestamp_epoch": "apple_cf_absolute_time",
                    "aggregation_timezone": "UTC",
                    "window_days": days,
                    "day": day,
                    "domain": domain,
                    "visit_count": int(group["visits"]),
                    "page_count": len(pages),
                    "pages_included": min(
                        len(pages), max_pages_per_document
                    ),
                    "aggregated": True,
                },
            )
        )
    return documents


def _read_database(
    path: Path,
    profile_id: str,
    max_visits: int,
    max_documents: int,
    max_pages_per_document: int,
    days: int,
    now: float,
) -> Tuple[List[Document], int]:
    connection = None
    try:
        resolved = path.resolve(strict=True)
        if not resolved.is_file():
            raise FileNotFoundError()
        database_uri = resolved.as_uri() + "?mode=ro&immutable=1"
        connection = sqlite3.connect(database_uri, uri=True, timeout=1.0)
    except (OSError, sqlite3.Error, ValueError) as error:
        raise _diagnostic_for_open(error)

    groups: Dict[Tuple[str, str], Dict[str, Any]] = {}
    rows_seen = 0
    try:
        connection.execute("PRAGMA query_only=ON")
        connection.execute("PRAGMA trusted_schema=OFF")
        schema = _detect_schema(connection)
        cutoff = now - days * 86400 - APPLE_EPOCH_OFFSET_SECONDS
        rows = connection.execute(
            _select_query(schema),
            (cutoff, max_visits),
        )
        for raw_url, raw_title, raw_visit_time in rows:
            rows_seen += 1
            safe_url = _safe_url(raw_url)
            timestamp = _apple_timestamp(raw_visit_time)
            if safe_url is None or timestamp is None or timestamp > now + 86400:
                continue
            url, domain = safe_url
            day = datetime.datetime.fromtimestamp(
                timestamp, datetime.timezone.utc
            ).date().isoformat()
            group = groups.setdefault(
                (day, domain),
                {
                    "pages": {},
                    "visits": 0,
                    "oldest": timestamp,
                    "newest": timestamp,
                },
            )
            group["visits"] += 1
            group["oldest"] = min(float(group["oldest"]), timestamp)
            group["newest"] = max(float(group["newest"]), timestamp)
            title = " ".join(str(raw_title or domain).replace("\x00", "").split())
            title, _count = redact_secrets(title[:500])
            page_key = (url, title)
            group["pages"][page_key] = int(group["pages"].get(page_key, 0)) + 1
    except (OSError, sqlite3.Error, ValueError, SafariHistoryError) as error:
        raise _diagnostic_for_read(error)
    finally:
        connection.close()

    return (
        _documents_from_groups(
            groups,
            profile_id,
            schema,
            max_documents,
            max_pages_per_document,
            days,
        ),
        rows_seen,
    )


def iter_apple_safari_history(config: Dict[str, Any]) -> Iterator[Document]:
    """Yield fail-closed, bounded daily/domain Safari history summaries.

    No document is yielded until every configured database has been read
    successfully, preventing a TCC or schema failure from producing a partial
    snapshot.
    """

    settings = _settings(config)
    databases = _database_entries(settings)
    max_visits = _integer(settings, "max_visits", 100000, 1, 1000000)
    max_documents = _integer(settings, "max_documents", 500, 1, 10000)
    max_pages = _integer(settings, "max_pages_per_document", 50, 1, 500)
    days = _integer(settings, "days", 3650, 1, 36500)
    now = datetime.datetime.now(datetime.timezone.utc).timestamp()

    documents: List[Document] = []
    visits_seen = 0
    for path, profile_id in databases:
        remaining_visits = max_visits - visits_seen
        remaining_documents = max_documents - len(documents)
        if remaining_visits <= 0 or remaining_documents <= 0:
            break
        database_documents, database_visits = _read_database(
            path,
            profile_id,
            remaining_visits,
            remaining_documents,
            max_pages,
            days,
            now,
        )
        visits_seen += database_visits
        documents.extend(database_documents)

    for document in documents:
        yield document


def iter_safari_history(config: Dict[str, Any]) -> Iterator[Document]:
    """Backward-friendly short alias for ``iter_apple_safari_history``."""

    return iter_apple_safari_history(config)

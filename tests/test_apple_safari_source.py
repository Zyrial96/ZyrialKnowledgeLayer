import datetime
import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List

import pytest

from zyrial_knowledge import apple_safari_source
from zyrial_knowledge.apple_safari_source import (
    APPLE_EPOCH_OFFSET_SECONDS,
    SafariHistoryError,
    iter_apple_safari_history,
    iter_safari_history,
)
from zyrial_knowledge.indexer import iter_sources
from zyrial_knowledge.models import Document


def _apple_time(timestamp: float) -> float:
    return timestamp - APPLE_EPOCH_OFFSET_SECONDS


def _write_current_database(path: Path, visits: List[Dict[str, Any]]) -> None:
    connection = sqlite3.connect(str(path))
    try:
        connection.executescript(
            "CREATE TABLE history_items ("
            "id INTEGER PRIMARY KEY, url TEXT NOT NULL, title TEXT"
            ");"
            "CREATE TABLE history_visits ("
            "id INTEGER PRIMARY KEY, history_item INTEGER NOT NULL, "
            "visit_time REAL NOT NULL, title TEXT"
            ");"
        )
        for index, visit in enumerate(visits, start=1):
            connection.execute(
                "INSERT INTO history_items(id, url, title) VALUES (?, ?, ?)",
                (index, visit["url"], visit.get("item_title", "")),
            )
            connection.execute(
                "INSERT INTO history_visits("
                "id, history_item, visit_time, title"
                ") VALUES (?, ?, ?, ?)",
                (
                    index,
                    index,
                    _apple_time(float(visit["timestamp"])),
                    visit.get("title"),
                ),
            )
        connection.commit()
    finally:
        connection.close()


def _write_legacy_database(path: Path, visits: List[Dict[str, Any]]) -> None:
    connection = sqlite3.connect(str(path))
    try:
        connection.executescript(
            "CREATE TABLE items ("
            "item_id INTEGER PRIMARY KEY, address TEXT NOT NULL, page_title TEXT"
            ");"
            "CREATE TABLE visits ("
            "id INTEGER PRIMARY KEY, item_id INTEGER NOT NULL, "
            "visit_timestamp REAL NOT NULL"
            ");"
        )
        for index, visit in enumerate(visits, start=1):
            connection.execute(
                "INSERT INTO items(item_id, address, page_title) VALUES (?, ?, ?)",
                (index, visit["url"], visit.get("title", "")),
            )
            connection.execute(
                "INSERT INTO visits(id, item_id, visit_timestamp) "
                "VALUES (?, ?, ?)",
                (index, index, _apple_time(float(visit["timestamp"]))),
            )
        connection.commit()
    finally:
        connection.close()


def test_current_schema_is_immutable_private_stable_and_provenanced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = datetime.datetime.now(datetime.timezone.utc).replace(
        hour=12, minute=0, second=0, microsecond=0
    ).timestamp()
    database = tmp_path / "private-profile-name" / "History.db"
    database.parent.mkdir()
    secret = "abc123abc123abc123abc123abc123"
    _write_current_database(
        database,
        [
            {
                "url": "https://alice:password@example.test/reset/%s"
                "?token=%s#fragment" % (secret, secret),
                "title": "Account api_key=%s" % secret,
                "timestamp": now,
            },
            {
                "url": "https://example.test/docs?page=private#section",
                "title": "Documentation",
                "timestamp": now - 60,
            },
            {
                "url": "https://other.test/home?email=private@example.test",
                "title": "Other",
                "timestamp": now - 120,
            },
        ],
    )
    before = hashlib.sha256(database.read_bytes()).hexdigest()
    connection_uris: List[str] = []
    real_connect = sqlite3.connect

    def capture_connect(database_value: str, **kwargs: Any) -> sqlite3.Connection:
        connection_uris.append(database_value)
        return real_connect(database_value, **kwargs)

    monkeypatch.setattr(apple_safari_source.sqlite3, "connect", capture_connect)
    settings = {
        "database_paths": [
            {
                "path": str(database),
                "profile": "/Users/private/Safari/Personal",
            }
        ],
        "days": 7,
        "max_documents": 10,
        "max_visits": 100,
        "max_pages_per_document": 10,
    }

    first = list(iter_apple_safari_history(settings))
    second = list(iter_safari_history(settings))

    assert len(first) == 2
    assert [item.source_uri for item in first] == [
        item.source_uri for item in second
    ]
    example = next(
        item for item in first if item.metadata["domain"] == "example.test"
    )
    serialized = json.dumps(example.__dict__, sort_keys=True)
    assert example.source_type == "browser_history"
    assert example.source_uri.startswith("browser-history://safari/")
    assert example.project == "browser_history"
    assert example.session_id == datetime.datetime.fromtimestamp(
        now, datetime.timezone.utc
    ).date().isoformat()
    assert example.created_at == now - 60
    assert example.modified_at == now
    assert example.metadata["visit_count"] == 2
    assert example.metadata["page_count"] == 2
    assert example.metadata["adapter"] == "apple_safari_history"
    assert example.metadata["schema_variant"] == "safari-history-current"
    assert example.metadata["access_mode"] == "sqlite_immutable_read_only"
    assert example.metadata["timestamp_epoch"] == "apple_cf_absolute_time"
    assert example.metadata["aggregation_timezone"] == "UTC"
    assert "?" not in example.content
    assert "#fragment" not in example.content
    assert "alice:password@" not in example.content
    assert secret not in example.content
    assert "[REDACTED]" in example.content
    assert "[REDACTED_SECRET]" in example.content
    assert str(database) not in serialized
    assert "private-profile-name" not in serialized
    assert "/Users/private/Safari/Personal" not in serialized
    assert connection_uris
    assert all(uri.startswith("file://") for uri in connection_uris)
    assert all(uri.endswith("?mode=ro&immutable=1") for uri in connection_uris)
    assert hashlib.sha256(database.read_bytes()).hexdigest() == before

    read_only = real_connect(connection_uris[0], uri=True)
    try:
        with pytest.raises(sqlite3.OperationalError):
            read_only.execute("DELETE FROM history_visits")
    finally:
        read_only.close()


def test_legacy_schema_and_apple_timestamp_are_supported(tmp_path: Path) -> None:
    timestamp = datetime.datetime(
        2024, 6, 15, 8, 30, tzinfo=datetime.timezone.utc
    ).timestamp()
    database = tmp_path / "Legacy.db"
    _write_legacy_database(
        database,
        [
            {
                "url": "https://legacy.example/path",
                "title": "Legacy page",
                "timestamp": timestamp,
            }
        ],
    )

    documents = list(
        iter_apple_safari_history(
            {
                "path": str(database),
                "days": 36500,
                "max_documents": 5,
            }
        )
    )

    assert len(documents) == 1
    assert documents[0].created_at == timestamp
    assert documents[0].modified_at == timestamp
    assert documents[0].metadata["schema_variant"] == "safari-history-legacy"
    assert documents[0].metadata["item_table"] == "items"
    assert documents[0].metadata["visit_table"] == "visits"
    assert "Legacy page" in documents[0].content


def test_global_limits_bound_visits_documents_pages_and_databases(
    tmp_path: Path,
) -> None:
    now = datetime.datetime.now(datetime.timezone.utc).timestamp()
    database = tmp_path / "History.db"
    _write_current_database(
        database,
        [
            {
                "url": "https://one.test/a",
                "title": "One",
                "timestamp": now,
            },
            {
                "url": "https://two.test/b",
                "title": "Two",
                "timestamp": now - 1,
            },
            {
                "url": "https://three.test/c",
                "title": "Three",
                "timestamp": now - 2,
            },
        ],
    )

    documents = list(
        iter_apple_safari_history(
            {
                "path": str(database),
                "days": 7,
                "max_visits": 2,
                "max_documents": 1,
                "max_pages_per_document": 1,
            }
        )
    )

    assert len(documents) == 1
    assert sum(item.metadata["visit_count"] for item in documents) <= 2
    with pytest.raises(ValueError, match="max_visits"):
        list(
            iter_apple_safari_history(
                {"path": str(database), "max_visits": 1000001}
            )
        )
    with pytest.raises(ValueError, match="at most 32"):
        list(
            iter_apple_safari_history(
                {"database_paths": [str(database)] * 33}
            )
        )


def test_tcc_denial_is_path_free_and_yields_no_partial_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = datetime.datetime.now(datetime.timezone.utc).timestamp()
    first = tmp_path / "First.db"
    second = tmp_path / "Private Profile Secret.db"
    _write_current_database(
        first,
        [{"url": "https://ok.test", "title": "OK", "timestamp": now}],
    )
    _write_current_database(
        second,
        [{"url": "https://blocked.test", "title": "Blocked", "timestamp": now}],
    )
    real_connect = sqlite3.connect

    def deny_second(database_value: str, **kwargs: Any) -> sqlite3.Connection:
        if "Private%20Profile%20Secret.db" in database_value:
            raise sqlite3.OperationalError(
                "authorization denied for /private/secret/History.db"
            )
        return real_connect(database_value, **kwargs)

    monkeypatch.setattr(apple_safari_source.sqlite3, "connect", deny_second)
    iterator = iter_apple_safari_history(
        {"database_paths": [str(first), str(second)], "days": 7}
    )

    with pytest.raises(SafariHistoryError) as error:
        list(iterator)
    assert error.value.code == "safari_history_access_denied"
    assert "Full Disk Access" in str(error.value)
    assert "Private Profile Secret" not in str(error.value)
    assert "/private/secret" not in str(error.value)


def test_unknown_schema_and_corrupt_database_fail_closed_with_safe_diagnostics(
    tmp_path: Path,
) -> None:
    unknown = tmp_path / "Unknown Secret.db"
    connection = sqlite3.connect(str(unknown))
    try:
        connection.execute("CREATE TABLE unrelated (secret TEXT)")
        connection.commit()
    finally:
        connection.close()
    corrupt = tmp_path / "Corrupt Secret.db"
    corrupt.write_bytes(b"not a sqlite database")

    with pytest.raises(SafariHistoryError) as schema_error:
        list(iter_apple_safari_history({"path": str(unknown)}))
    assert schema_error.value.code == "safari_history_unsupported_schema"
    assert "Unknown Secret" not in str(schema_error.value)

    with pytest.raises(SafariHistoryError) as corrupt_error:
        list(iter_apple_safari_history({"path": str(corrupt)}))
    assert corrupt_error.value.code == "safari_history_database_invalid"
    assert "Corrupt Secret" not in str(corrupt_error.value)


def test_safari_and_chrome_share_one_safe_browser_history_snapshot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    chrome = Document(
        "browser_history",
        "browser-history://chrome/profile/2026-07-26/example.test",
        "Chrome",
        "Chrome history",
    )
    safari = Document(
        "browser_history",
        "browser-history://safari/profile/2026-07-26/example.test",
        "Safari",
        "Safari history",
    )
    calls: List[str] = []

    def fake_chrome(_settings: Dict[str, Any]) -> List[Document]:
        calls.append("chrome")
        return [chrome]

    def fake_safari(_settings: Dict[str, Any]) -> List[Document]:
        calls.append("safari")
        return [safari]

    monkeypatch.setattr("zyrial_knowledge.indexer.iter_chrome_history", fake_chrome)
    monkeypatch.setattr(
        "zyrial_knowledge.indexer.iter_apple_safari_history",
        fake_safari,
    )
    for source_name in (
        "iter_codex_sessions",
        "iter_claude_sessions",
        "iter_opencode_sessions",
        "iter_antigravity_sessions",
        "iter_hermes_sessions",
    ):
        monkeypatch.setattr(
            "zyrial_knowledge.indexer.%s" % source_name,
            lambda *_args: [],
        )

    config = {
        "document_roots": [],
        "chrome_history": {"enabled": True},
        "apple_safari_history": {"enabled": True},
    }
    assert list(iter_sources(config, "browser-history")) == [chrome, safari]
    assert calls == ["chrome", "safari"]

    calls.clear()
    assert list(iter_sources(config, "all")) == []
    config["apple_safari_history"]["sync_with_all"] = True
    assert list(iter_sources(config, "all")) == [safari]

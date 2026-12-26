import hashlib
import json
import plistlib
import sqlite3
from pathlib import Path
from typing import Any, List

import pytest

from zyrial_knowledge import apple_messages_source
from zyrial_knowledge.apple_messages_source import (
    AppleMessagesSourceError,
    diagnose_apple_messages,
    iter_apple_messages,
)


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _create_messages_database(path: Path, attributed_column: str = "attributedBody") -> None:
    connection = sqlite3.connect(str(path))
    try:
        connection.executescript(
            """
            CREATE TABLE message (
                ROWID INTEGER PRIMARY KEY,
                guid TEXT,
                text TEXT,
                "%s" BLOB,
                date INTEGER,
                date_read INTEGER,
                is_from_me INTEGER,
                service TEXT,
                handle_id INTEGER
            );
            CREATE TABLE handle (
                ROWID INTEGER PRIMARY KEY,
                id TEXT,
                service TEXT
            );
            CREATE TABLE chat (
                ROWID INTEGER PRIMARY KEY,
                guid TEXT,
                chat_identifier TEXT,
                display_name TEXT,
                service_name TEXT
            );
            CREATE TABLE chat_message_join (chat_id INTEGER, message_id INTEGER);
            CREATE TABLE attachment (
                ROWID INTEGER PRIMARY KEY,
                guid TEXT,
                filename TEXT,
                transfer_name TEXT,
                mime_type TEXT,
                total_bytes INTEGER
            );
            CREATE TABLE message_attachment_join (
                message_id INTEGER,
                attachment_id INTEGER
            );
            """
            % attributed_column
        )
        connection.execute(
            "INSERT INTO handle VALUES (?, ?, ?)",
            (1, "alice@example.test", "iMessage"),
        )
        connection.execute(
            "INSERT INTO chat VALUES (?, ?, ?, ?, ?)",
            (1, "chat-guid-private", "alice@example.test", "Projektgruppe", "iMessage"),
        )
        connection.execute(
            "INSERT INTO attachment VALUES (?, ?, ?, ?, ?, ?)",
            (
                1,
                "attachment-guid-private",
                "/Users/private/Library/Messages/Attachments/secret/report.pdf",
                "Quartalsbericht.pdf",
                "application/pdf",
                12345,
            ),
        )
        connection.execute(
            'INSERT INTO message '
            '(ROWID, guid, text, "%s", date, date_read, is_from_me, service, handle_id) '
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)" % attributed_column,
            (
                1,
                "message-guid-private",
                "Hallo, password=supersecret123",
                None,
                800000000000000000,
                800000001000000000,
                0,
                "iMessage",
                1,
            ),
        )
        attributed = plistlib.dumps(
            {"NS.string": "Nur im Archiv api_key=abcdefghijklmnop"},
            fmt=plistlib.FMT_BINARY,
        )
        connection.execute(
            'INSERT INTO message '
            '(ROWID, guid, text, "%s", date, date_read, is_from_me, service, handle_id) '
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)" % attributed_column,
            (
                2,
                "message-guid-attributed",
                None,
                attributed,
                800000002000000000,
                0,
                1,
                "SMS",
                1,
            ),
        )
        connection.execute("INSERT INTO chat_message_join VALUES (?, ?)", (1, 1))
        connection.execute("INSERT INTO chat_message_join VALUES (?, ?)", (1, 2))
        connection.execute("INSERT INTO message_attachment_join VALUES (?, ?)", (1, 1))
        connection.commit()
    finally:
        connection.close()


def test_messages_snapshot_is_read_only_redacted_and_provenance_complete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database = tmp_path / "private-owner" / "chat.db"
    database.parent.mkdir()
    _create_messages_database(database)
    before = _digest(database)
    connection_targets: List[str] = []
    real_connect = sqlite3.connect

    def capture_connect(database_value: str, **kwargs: Any) -> sqlite3.Connection:
        connection_targets.append(str(database_value))
        return real_connect(database_value, **kwargs)

    monkeypatch.setattr(apple_messages_source.sqlite3, "connect", capture_connect)
    settings = {
        "database": str(database),
        "source_instance": "primary-mac",
        "max_documents": 10,
    }
    first = list(iter_apple_messages(settings))
    second = list(iter_apple_messages(settings))

    assert len(first) == 2
    assert [item.source_uri for item in first] == [
        item.source_uri for item in second
    ]
    assert all(item.source_uri.startswith("apple-messages://local-") for item in first)
    assert all(str(database) not in item.source_uri for item in first)
    assert all(str(database.parent) not in json.dumps(item.metadata) for item in first)
    assert _digest(database) == before
    assert any(target.endswith("?mode=ro") for target in connection_targets)
    assert any(target.endswith("?mode=ro&immutable=1") for target in connection_targets)

    plain = next(item for item in first if item.metadata["text_origin"] == "text")
    archived = next(
        item for item in first if item.metadata["text_origin"] == "attributed_body"
    )
    assert "alice@example.test" in plain.content
    assert "Projektgruppe" in plain.content
    assert "Quartalsbericht.pdf" in plain.content
    assert "supersecret123" not in plain.content
    assert "[REDACTED_SECRET]" in plain.content
    assert "Nur im Archiv" in archived.content
    assert "abcdefghijklmnop" not in archived.content
    assert plain.metadata["source_table"] == "message"
    assert plain.metadata["access_mode"] == "read_only_snapshot"
    assert plain.metadata["attachments"][0]["metadata_only"] is True
    assert plain.metadata["attachment_bytes_read"] is False
    assert "attachment-guid-private" not in json.dumps(plain.metadata)
    assert "message-guid-private" not in json.dumps(plain.metadata)


def test_messages_accepts_attributed_body_schema_variant(tmp_path: Path) -> None:
    database = tmp_path / "chat.db"
    _create_messages_database(database, attributed_column="attributed_body")

    documents = list(
        iter_apple_messages(
            {
                "database": str(database),
                "max_documents": 10,
                "snapshot_copy": False,
            }
        )
    )

    assert len(documents) == 2
    assert any(
        item.metadata["text_origin"] == "attributed_body" for item in documents
    )
    assert all(item.metadata["access_mode"] == "immutable" for item in documents)


def test_messages_limits_are_all_or_nothing_and_do_not_mutate(tmp_path: Path) -> None:
    database = tmp_path / "chat.db"
    _create_messages_database(database)
    before = database.stat()

    with pytest.raises(AppleMessagesSourceError) as captured:
        list(
            iter_apple_messages(
                {"database": str(database), "max_documents": 1}
            )
        )

    assert captured.value.status == "document_limit_exceeded"
    after = database.stat()
    assert (after.st_size, after.st_mtime_ns) == (before.st_size, before.st_mtime_ns)
    diagnosis = diagnose_apple_messages(
        {"database": str(database), "max_documents": 1}
    )
    assert diagnosis["status"] == "document_limit_exceeded"
    assert str(database) not in json.dumps(diagnosis)


def test_messages_tcc_and_schema_errors_are_clear_and_path_free(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database = tmp_path / "secret" / "chat.db"
    database.parent.mkdir()
    _create_messages_database(database)
    real_connect = sqlite3.connect

    def deny_connect(database_value: str, **kwargs: Any) -> sqlite3.Connection:
        if str(database_value).endswith("?mode=ro"):
            raise sqlite3.OperationalError("authorization denied for private path")
        return real_connect(database_value, **kwargs)

    monkeypatch.setattr(apple_messages_source.sqlite3, "connect", deny_connect)
    diagnosis = diagnose_apple_messages({"database": str(database)})
    assert diagnosis["status"] == "tcc_denied"
    assert str(database) not in json.dumps(diagnosis)

    monkeypatch.setattr(apple_messages_source.sqlite3, "connect", real_connect)
    unsupported = tmp_path / "unsupported.db"
    connection = sqlite3.connect(str(unsupported))
    connection.execute("CREATE TABLE unrelated (id INTEGER)")
    connection.commit()
    connection.close()
    schema_diagnosis = diagnose_apple_messages({"database": str(unsupported)})
    assert schema_diagnosis["status"] == "schema_unsupported"

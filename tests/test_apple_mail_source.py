import hashlib
import json
import sqlite3
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Iterator, List, Tuple

import pytest

from zyrial_knowledge import apple_mail_source
from zyrial_knowledge.apple_mail_source import (
    AppleMailSourceError,
    diagnose_apple_mail,
    iter_apple_mail,
)


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_emlx(
    path: Path,
    message_id: str = "<stable@example.test>",
    body: str = "Sichtbarer Text password=supersecret123",
) -> None:
    message = EmailMessage()
    message["Subject"] = "Projektstatus api_key=abcdefghijklmnop"
    message["From"] = "Alice <alice@example.test>"
    message["To"] = "Bob <bob@example.test>"
    message["Cc"] = "Team <team@example.test>"
    message["Date"] = "Wed, 22 Jul 2026 12:00:00 +0200"
    message["Message-ID"] = message_id
    message.set_content(body)
    message.add_attachment(
        b"\x00\x01BINARY-PRIVATE-BYTES\xff",
        maintype="application",
        subtype="octet-stream",
        filename="Vertrag.bin",
    )
    raw = message.as_bytes()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(
        str(len(raw)).encode("ascii")
        + b"\n"
        + raw
        + b"\n<?xml version='1.0'?><plist><string>PRIVATE TRAILER</string></plist>"
    )


def _create_envelope(path: Path, message_id: str = "<stable@example.test>") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(path))
    try:
        connection.executescript(
            """
            CREATE TABLE subjects (ROWID INTEGER PRIMARY KEY, subject TEXT);
            CREATE TABLE addresses (ROWID INTEGER PRIMARY KEY, address TEXT);
            CREATE TABLE mailboxes (ROWID INTEGER PRIMARY KEY, name TEXT);
            CREATE TABLE messages (
                ROWID INTEGER PRIMARY KEY,
                message_id TEXT,
                subject INTEGER,
                sender INTEGER,
                "to" TEXT,
                cc TEXT,
                date_sent REAL,
                date_received REAL,
                snippet TEXT,
                mailbox INTEGER
            );
            """
        )
        connection.execute(
            "INSERT INTO subjects VALUES (?, ?)", (1, "Projektstatus")
        )
        connection.execute(
            "INSERT INTO addresses VALUES (?, ?)", (1, "alice@example.test")
        )
        connection.execute("INSERT INTO mailboxes VALUES (?, ?)", (1, "INBOX"))
        connection.execute(
            'INSERT INTO messages '
            '(ROWID, message_id, subject, sender, "to", cc, date_sent, '
            "date_received, snippet, mailbox) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                42,
                message_id,
                1,
                1,
                "bob@example.test",
                "",
                1784714400,
                1784714460,
                "Kurze Vorschau",
                1,
            ),
        )
        connection.commit()
    finally:
        connection.close()


def _assert_no_bytes(value: Any) -> None:
    if isinstance(value, dict):
        for item in value.values():
            _assert_no_bytes(item)
    elif isinstance(value, list):
        for item in value:
            _assert_no_bytes(item)
    else:
        assert not isinstance(value, (bytes, bytearray, memoryview))


def test_emlx_reads_visible_body_and_attachment_names_without_binary_or_paths(
    tmp_path: Path,
) -> None:
    root = tmp_path / "private-owner" / "V10"
    emlx = root / "Account" / "Inbox.mbox" / "Data" / "1.emlx"
    _write_emlx(emlx)
    before = _digest(emlx)
    settings = {
        "emlx_roots": [str(root)],
        "source_instance": "primary-mac",
        "max_documents": 10,
    }

    first = list(iter_apple_mail(settings))
    second = list(iter_apple_mail(settings))

    assert len(first) == 1
    document = first[0]
    assert document.source_uri == second[0].source_uri
    assert document.source_uri.startswith("apple-mail://local-")
    assert str(root) not in document.source_uri
    assert str(root) not in json.dumps(document.metadata)
    assert _digest(emlx) == before
    assert "Sichtbarer Text" in document.content
    assert "Vertrag.bin" in document.content
    assert "BINARY-PRIVATE-BYTES" not in document.content
    assert "PRIVATE TRAILER" not in document.content
    assert "supersecret123" not in document.content
    assert "abcdefghijklmnop" not in document.title
    assert document.metadata["attachments"][0]["name"] == "Vertrag.bin"
    assert document.metadata["attachment_payloads_decoded"] is False
    assert document.metadata["attachment_binary_indexed"] is False
    assert document.metadata["emlx_trailer_bytes_read"] is False
    _assert_no_bytes(document.metadata)


def test_envelope_index_schema_variant_is_snapshot_read_only_and_deduplicated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    envelope = tmp_path / "private" / "Envelope Index"
    _create_envelope(envelope)
    root = tmp_path / "Mail"
    _write_emlx(root / "Inbox" / "42.emlx")
    envelope_before = _digest(envelope)
    connection_targets: List[str] = []
    real_connect = sqlite3.connect

    def capture_connect(database_value: str, **kwargs: Any) -> sqlite3.Connection:
        connection_targets.append(str(database_value))
        return real_connect(database_value, **kwargs)

    monkeypatch.setattr(apple_mail_source.sqlite3, "connect", capture_connect)
    documents = list(
        iter_apple_mail(
            {
                "envelope_indexes": [str(envelope)],
                "emlx_roots": [str(root)],
                "max_documents": 10,
            }
        )
    )

    assert len(documents) == 1
    assert documents[0].metadata["record_kind"] == "emlx"
    assert "Sichtbarer Text" in documents[0].content
    assert _digest(envelope) == envelope_before
    assert any(target.endswith("?mode=ro") for target in connection_targets)
    assert any(target.endswith("?mode=ro&immutable=1") for target in connection_targets)
    assert str(envelope) not in json.dumps(documents[0].metadata)


def test_mail_limits_are_all_or_nothing_and_files_are_not_mutated(
    tmp_path: Path,
) -> None:
    root = tmp_path / "Mail"
    first_path = root / "1.emlx"
    second_path = root / "2.emlx"
    _write_emlx(first_path, message_id="<one@example.test>")
    _write_emlx(second_path, message_id="<two@example.test>")
    before = [(path.stat().st_size, path.stat().st_mtime_ns) for path in (first_path, second_path)]

    with pytest.raises(AppleMailSourceError) as captured:
        list(
            iter_apple_mail(
                {"emlx_roots": [str(root)], "max_documents": 1}
            )
        )

    assert captured.value.status == "document_limit_exceeded"
    after = [(path.stat().st_size, path.stat().st_mtime_ns) for path in (first_path, second_path)]
    assert after == before
    diagnosis = diagnose_apple_mail(
        {"emlx_roots": [str(root)], "max_documents": 1}
    )
    assert diagnosis["status"] == "document_limit_exceeded"
    assert str(root) not in json.dumps(diagnosis)


def test_mail_tcc_and_schema_errors_are_clear_and_path_free(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "secret" / "Mail"
    _write_emlx(root / "1.emlx")

    def denied_walk(*args: Any, **kwargs: Any) -> Iterator[Tuple[str, List[str], List[str]]]:
        raise PermissionError("operation not permitted: private mail root")

    monkeypatch.setattr(apple_mail_source.os, "walk", denied_walk)
    diagnosis = diagnose_apple_mail({"emlx_roots": [str(root)]})
    assert diagnosis["status"] == "tcc_denied"
    assert str(root) not in json.dumps(diagnosis)

    envelope = tmp_path / "unsupported-envelope"
    connection = sqlite3.connect(str(envelope))
    connection.execute("CREATE TABLE unrelated (id INTEGER)")
    connection.commit()
    connection.close()
    schema_diagnosis = diagnose_apple_mail(
        {"envelope_indexes": [str(envelope)], "emlx_roots": []}
    )
    assert schema_diagnosis["status"] == "schema_unsupported"

import gzip
import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List

import pytest

from zyrial_knowledge import apple_notes_source
from zyrial_knowledge.apple_notes_source import (
    CONFIG_SCHEMA,
    _timestamp,
    iter_apple_notes,
)


def _create_notes_database(path: Path) -> None:
    connection = sqlite3.connect(str(path))
    try:
        connection.executescript(
            "CREATE TABLE ZICCLOUDSYNCINGOBJECT ("
            "Z_PK INTEGER PRIMARY KEY, ZIDENTIFIER TEXT, ZTITLE1 TEXT, "
            "ZTITLE2 TEXT, ZSNIPPET TEXT, ZFOLDER INTEGER, "
            "ZCREATIONDATE1 REAL, ZMODIFICATIONDATE1 REAL, "
            "ZISPASSWORDPROTECTED INTEGER);"
            "CREATE TABLE ZICNOTEDATA (ZNOTE INTEGER, ZDATA BLOB);"
        )
        connection.execute(
            "INSERT INTO ZICCLOUDSYNCINGOBJECT VALUES "
            "(1, 'folder-1', NULL, 'Privat', NULL, NULL, NULL, NULL, 0)"
        )
        connection.execute(
            "INSERT INTO ZICCLOUDSYNCINGOBJECT VALUES "
            "(2, 'note-plain', 'Einkauf', NULL, 'Milch und Brot', 1, 0, 60, 0)"
        )
        connection.execute(
            "INSERT INTO ZICNOTEDATA VALUES (2, ?)",
            (gzip.compress(b"Milch\napi_key=abcdefghijklmnop"),),
        )
        connection.execute(
            "INSERT INTO ZICCLOUDSYNCINGOBJECT VALUES "
            "(3, 'note-locked', 'Tresor', NULL, 'Gesperrt', 1, 120, 180, 1)"
        )
        connection.execute(
            "INSERT INTO ZICNOTEDATA VALUES (3, ?)", (b"must-not-appear",)
        )
        connection.execute(
            "INSERT INTO ZICCLOUDSYNCINGOBJECT VALUES "
            "(4, 'note-protobuf', 'Strukturiert', NULL, 'Nur Metadaten', 1, "
            "240, 300, 0)"
        )
        connection.execute(
            "INSERT INTO ZICNOTEDATA VALUES (4, ?)",
            (b"\x08\x01\x00SENSITIVEBODY",),
        )
        connection.commit()
    finally:
        connection.close()


def test_notes_snapshot_is_read_only_stable_redacted_and_provenanced(
    tmp_path: Path,
) -> None:
    database = tmp_path / "private NoteStore.sqlite"
    _create_notes_database(database)
    before = database.read_bytes()
    diagnostics: List[Dict[str, Any]] = []

    first = list(
        iter_apple_notes(
            {
                "path": str(database),
                "snapshot": True,
                "max_records": 10,
                "max_text_chars": 10000,
            },
            diagnostics,
        )
    )
    second = list(iter_apple_notes({"path": str(database), "snapshot": True}))

    assert database.read_bytes() == before
    assert diagnostics == []
    assert len(first) == 3
    assert [document.source_uri for document in first] == [
        document.source_uri for document in second
    ]
    plain = next(document for document in first if document.title == "Einkauf")
    assert plain.source_type == "apple_notes"
    assert plain.source_uri.startswith("apple-notes://")
    assert str(database) not in plain.source_uri
    assert str(database) not in json.dumps(plain.metadata)
    assert plain.metadata["folder"] == "Privat"
    assert plain.metadata["body_status"] == "decoded_utf8"
    assert "Milch" in plain.content
    assert "abcdefghijklmnop" not in plain.content
    assert "[REDACTED_SECRET]" in plain.content
    assert plain.created_at == 978307200.0
    assert plain.modified_at == 978307260.0
    assert plain.metadata["read_mode"] == "snapshot"
    assert set(plain.metadata["provenance"]) == {
        "platform",
        "application",
        "database",
        "record",
    }

    locked = next(document for document in first if document.title == "Tresor")
    assert locked.metadata["locked"] is True
    assert locked.metadata["body_status"] == "locked"
    assert "must-not-appear" not in locked.content
    structured = next(
        document for document in first if document.title == "Strukturiert"
    )
    assert structured.metadata["body_status"] == "structured_payload"
    assert "SENSITIVEBODY" not in structured.content


def test_notes_immutable_mode_enforces_read_only_and_hard_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database = tmp_path / "NoteStore.sqlite"
    _create_notes_database(database)
    real_connect = sqlite3.connect
    connection_uris: List[str] = []

    def capture_connect(value: str, **kwargs: Any) -> sqlite3.Connection:
        connection_uris.append(value)
        return real_connect(value, **kwargs)

    monkeypatch.setattr(apple_notes_source.sqlite3, "connect", capture_connect)
    diagnostics: List[Dict[str, Any]] = []
    documents = list(
        iter_apple_notes(
            {"path": str(database), "snapshot": False, "max_records": 1},
            diagnostics,
        )
    )

    assert len(documents) == 1
    assert documents[0].metadata["source_truncated"] is True
    assert diagnostics == [
        {
            "source": "apple_notes",
            "status": "unavailable",
            "code": "record_limit_reached",
            "max_records": 1,
        }
    ]
    assert all(uri.endswith("?mode=ro&immutable=1") for uri in connection_uris)
    read_only = real_connect(connection_uris[0], uri=True)
    try:
        with pytest.raises(sqlite3.OperationalError):
            read_only.execute("DELETE FROM ZICNOTEDATA")
    finally:
        read_only.close()


def test_notes_fail_closed_for_unknown_schema_and_tcc(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database = tmp_path / "unknown.sqlite"
    connection = sqlite3.connect(str(database))
    connection.execute("CREATE TABLE unrelated (secret TEXT)")
    connection.execute("INSERT INTO unrelated VALUES ('must-not-leak')")
    connection.commit()
    connection.close()
    diagnostics: List[Dict[str, Any]] = []

    assert list(iter_apple_notes({"path": str(database)}, diagnostics)) == []
    assert diagnostics[-1]["code"] == "unsupported_schema"
    assert str(database) not in json.dumps(diagnostics)

    @contextmanager
    def denied(_path: Path, _snapshot: bool) -> Iterator[Any]:
        raise PermissionError("TCC denied /private/path token=secret-value")
        yield

    monkeypatch.setattr(apple_notes_source, "_open_readonly_database", denied)
    diagnostics = []
    assert list(iter_apple_notes({"path": str(database)}, diagnostics)) == []
    assert diagnostics == [
        {
            "source": "apple_notes",
            "status": "unavailable",
            "code": "access_denied",
        }
    ]


def test_notes_config_and_timestamp_contract() -> None:
    assert CONFIG_SCHEMA["required"] == ["path"]
    assert CONFIG_SCHEMA["properties"]["snapshot"]["default"] is True
    assert _timestamp("2026-07-26T10:00:00Z") == 1785060000.0
    assert _timestamp(float("nan")) is None
    assert _timestamp("not-a-date") is None

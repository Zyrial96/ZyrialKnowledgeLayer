import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List

import pytest

from zyrial_knowledge import apple_contacts_source
from zyrial_knowledge.apple_contacts_source import (
    CONFIG_SCHEMA,
    iter_apple_contacts,
)


def _create_modern_contacts(path: Path) -> None:
    connection = sqlite3.connect(str(path))
    try:
        connection.executescript(
            "CREATE TABLE ZABCDRECORD ("
            "Z_PK INTEGER PRIMARY KEY, ZUNIQUEID TEXT, ZFIRSTNAME TEXT, "
            "ZLASTNAME TEXT, ZORGANIZATION TEXT, ZNICKNAME TEXT, ZNOTE TEXT, "
            "ZCREATIONDATE REAL, ZMODIFICATIONDATE REAL);"
            "CREATE TABLE ZABCDEMAILADDRESS (ZOWNER INTEGER, ZADDRESS TEXT);"
            "CREATE TABLE ZABCDPHONENUMBER (ZOWNER INTEGER, ZFULLNUMBER TEXT);"
        )
        connection.execute(
            "INSERT INTO ZABCDRECORD VALUES "
            "(1, 'contact-1', 'Ada', 'Lovelace', 'Analytical Engines', NULL, "
            "'api_key=abcdefghijklmnop', 0, 60)"
        )
        connection.execute(
            "INSERT INTO ZABCDEMAILADDRESS VALUES (1, 'ada@example.test')"
        )
        connection.execute(
            "INSERT INTO ZABCDPHONENUMBER VALUES (1, '+49 123 456')"
        )
        connection.commit()
    finally:
        connection.close()


def _create_simple_contacts(path: Path) -> None:
    connection = sqlite3.connect(str(path))
    try:
        connection.executescript(
            "CREATE TABLE contacts ("
            "id INTEGER PRIMARY KEY, uuid TEXT, first_name TEXT, last_name TEXT, "
            "company TEXT, created_at TEXT, modified_at TEXT);"
            "CREATE TABLE emails (contact_id INTEGER, email TEXT);"
            "CREATE TABLE phones (contact_id INTEGER, phone TEXT);"
        )
        connection.execute(
            "INSERT INTO contacts VALUES "
            "(7, 'simple-7', 'Grace', 'Hopper', 'Navy', "
            "'2026-07-25T10:00:00Z', '2026-07-26T10:00:00Z')"
        )
        connection.execute(
            "INSERT INTO emails VALUES (7, 'grace@example.test')"
        )
        connection.execute("INSERT INTO phones VALUES (7, '+1 555')")
        connection.commit()
    finally:
        connection.close()


def test_contacts_modern_schema_is_read_only_redacted_and_provenanced(
    tmp_path: Path,
) -> None:
    database = tmp_path / "AddressBook-v22.abcddb"
    _create_modern_contacts(database)
    before = database.read_bytes()

    first = list(iter_apple_contacts({"path": str(database)}))
    second = list(iter_apple_contacts({"path": str(database)}))

    assert database.read_bytes() == before
    assert len(first) == 1
    assert first[0].source_uri == second[0].source_uri
    contact = first[0]
    assert contact.source_type == "apple_contacts"
    assert contact.title == "Ada Lovelace"
    assert "ada@example.test" in contact.content
    assert "+49 123 456" in contact.content
    assert "abcdefghijklmnop" not in contact.content
    assert "[REDACTED_SECRET]" in contact.content
    assert contact.created_at == 978307200.0
    assert contact.modified_at == 978307260.0
    assert contact.metadata["read_mode"] == "snapshot"
    assert contact.metadata["email_count"] == 1
    assert str(database) not in contact.source_uri
    assert str(database) not in json.dumps(contact.metadata)
    assert set(contact.metadata["provenance"]) == {
        "platform",
        "application",
        "database",
        "record",
    }


def test_contacts_tolerates_simple_schema_and_applies_value_limits(
    tmp_path: Path,
) -> None:
    database = tmp_path / "simple.sqlite"
    _create_simple_contacts(database)
    connection = sqlite3.connect(str(database))
    connection.execute("INSERT INTO emails VALUES (7, 'second@example.test')")
    connection.commit()
    connection.close()

    documents = list(
        iter_apple_contacts(
            {
                "apple_contacts": {
                    "path": str(database),
                    "snapshot": False,
                    "max_values_per_contact": 1,
                }
            }
        )
    )

    assert len(documents) == 1
    contact = documents[0]
    assert contact.title == "Grace Hopper"
    assert contact.metadata["email_count"] == 1
    assert contact.metadata["email_values_truncated"] is True
    assert contact.metadata["read_mode"] == "immutable"
    assert contact.created_at == 1784973600.0
    assert contact.modified_at == 1785060000.0


def test_contacts_hard_record_limit_and_unknown_schema_fail_closed(
    tmp_path: Path,
) -> None:
    database = tmp_path / "many.sqlite"
    _create_simple_contacts(database)
    connection = sqlite3.connect(str(database))
    connection.execute(
        "INSERT INTO contacts VALUES "
        "(8, 'simple-8', 'Second', 'Person', NULL, NULL, NULL)"
    )
    connection.commit()
    connection.close()
    diagnostics: List[Dict[str, Any]] = []

    documents = list(
        iter_apple_contacts(
            {"path": str(database), "max_records": 1}, diagnostics
        )
    )

    assert len(documents) == 1
    assert diagnostics[-1]["code"] == "record_limit_reached"
    unknown = tmp_path / "unknown.sqlite"
    connection = sqlite3.connect(str(unknown))
    connection.execute("CREATE TABLE secrets (value TEXT)")
    connection.commit()
    connection.close()
    diagnostics = []
    assert list(iter_apple_contacts({"path": str(unknown)}, diagnostics)) == []
    assert diagnostics[-1]["code"] == "unsupported_schema"


def test_contacts_tcc_is_sanitized_and_config_schema_is_explicit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database = tmp_path / "contacts.sqlite"
    _create_simple_contacts(database)

    @contextmanager
    def denied(_path: Path, _snapshot: bool) -> Iterator[Any]:
        raise PermissionError("TCC private path password=secret-value")
        yield

    monkeypatch.setattr(apple_contacts_source, "_open_readonly_database", denied)
    diagnostics: List[Dict[str, Any]] = []
    assert list(iter_apple_contacts({"path": str(database)}, diagnostics)) == []
    assert diagnostics == [
        {
            "source": "apple_contacts",
            "status": "unavailable",
            "code": "access_denied",
        }
    ]
    assert str(database) not in json.dumps(diagnostics)
    assert CONFIG_SCHEMA["required"] == ["path"]
    assert CONFIG_SCHEMA["properties"]["max_records"]["maximum"] == 100000

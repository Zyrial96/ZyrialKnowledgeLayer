import hashlib
import json
import os
import sqlite3
import time
from pathlib import Path
from typing import Any, Dict, List

from zyrial_knowledge.life_graph import build_life_graph
from zyrial_knowledge.models import Document
from zyrial_knowledge.verify import (
    _external_source_coverage,
    _life_graph_audit,
    _onenote_audit,
    verify,
)


class _Store:
    def __init__(self, database: Path) -> None:
        self.connection = sqlite3.connect(str(database))

    def close(self) -> None:
        self.connection.close()


class _ProcessResult:
    returncode = 0


def test_onenote_audit_requires_and_passes_authenticated_archives(
    monkeypatch, tmp_path: Path
) -> None:
    python_path = tmp_path / "python"
    script_path = tmp_path / "verify.py"
    report_path = tmp_path / "report.json"
    wrapped_key = tmp_path / "master-key.age"
    identity = tmp_path / "identity"
    for path in (python_path, script_path, wrapped_key, identity):
        path.write_text("placeholder", encoding="utf-8")
        os.chmod(str(path), 0o600)

    def fake_run(command: List[str], **_kwargs: Any) -> _ProcessResult:
        assert command[-4:] == [
            "--wrapped-key",
            str(wrapped_key),
            "--identity",
            str(identity),
        ]
        report_path.write_text(
            json.dumps(
                {
                    "status": "ok",
                    "violations": [],
                    "observed": {
                        "secure_archives": 127,
                        "authenticated_archives": 127,
                    },
                    "archive_validation": {
                        "mode": "authenticated",
                        "authenticated_payloads": True,
                        "limitation_code": None,
                    },
                }
            ),
            encoding="utf-8",
        )
        os.chmod(str(report_path), 0o600)
        return _ProcessResult()

    import zyrial_knowledge.verify as verify_module

    monkeypatch.setattr(verify_module.subprocess, "run", fake_run)
    result = _onenote_audit(
        {
            "onenote_verification": {
                "enabled": True,
                "python": str(python_path),
                "script": str(script_path),
                "report": str(report_path),
                "wrapped_key": str(wrapped_key),
                "identity": str(identity),
                "require_authenticated_archives": True,
            }
        }
    )

    assert result["ok"] is True
    assert result["observed"]["authenticated_archives"] == 127
    assert result["archive_verification"]["authenticated_payloads"] is True


def _database(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(str(path))
    connection.executescript(
        """
        PRAGMA foreign_keys=ON;
        CREATE TABLE documents (
            id TEXT PRIMARY KEY,
            source_type TEXT NOT NULL,
            source_uri TEXT NOT NULL,
            title TEXT NOT NULL,
            project TEXT NOT NULL DEFAULT '',
            session_id TEXT NOT NULL DEFAULT '',
            created_at REAL,
            modified_at REAL,
            content_hash TEXT NOT NULL,
            metadata_json TEXT NOT NULL DEFAULT '{}',
            raw_chars INTEGER NOT NULL DEFAULT 0,
            redactions INTEGER NOT NULL DEFAULT 0,
            indexed_at REAL NOT NULL
        );
        CREATE TABLE chunks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            document_id TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
            chunk_index INTEGER NOT NULL,
            content TEXT NOT NULL,
            content_hash TEXT NOT NULL,
            title TEXT NOT NULL DEFAULT '',
            source_type TEXT NOT NULL DEFAULT '',
            project TEXT NOT NULL DEFAULT '',
            UNIQUE(document_id, chunk_index)
        );
        """
    )
    return connection


def _insert(
    connection: sqlite3.Connection,
    doc_id: str = "doc-1",
    content: str = "Redigiertes, lokales Projektwissen.",
    indexed_at: float = None,
) -> None:
    timestamp = float(indexed_at if indexed_at is not None else time.time())
    connection.execute(
        """
        INSERT INTO documents(
            id, source_type, source_uri, title, project, session_id,
            created_at, modified_at, content_hash, redactions, indexed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            doc_id,
            "session_codex",
            "codex://%s" % doc_id,
            "Projektwissen %s" % doc_id,
            "Demo-OS",
            "session-1",
            timestamp,
            timestamp,
            "document-hash-%s" % doc_id,
            0,
            timestamp,
        ),
    )
    connection.execute(
        """
        INSERT INTO chunks(
            document_id, chunk_index, content, content_hash,
            title, source_type, project
        ) VALUES (?, 0, ?, ?, ?, ?, ?)
        """,
        (
            doc_id,
            content,
            "chunk-hash-%s" % doc_id,
            "Projektwissen %s" % doc_id,
            "session_codex",
            "Demo-OS",
        ),
    )
    connection.commit()


def _config(tmp_path: Path, database: Path) -> Dict[str, Any]:
    graphify_directory = tmp_path / "global-graphify"
    return {
        "database": str(database),
        "life_graph_directory": str(tmp_path / "life-graph"),
        "life_graph_global_alias": "personal-life",
        "graphify_global_directory": str(graphify_directory),
        "max_life_graph_age_seconds": 3600,
    }


def _write_global_graph(config: Dict[str, Any]) -> None:
    graph_path = (
        Path(str(config["life_graph_directory"])) / "graphify-out" / "graph.json"
    )
    payload = json.loads(graph_path.read_text(encoding="utf-8"))
    alias = str(config["life_graph_global_alias"])
    prefix = alias + "::"
    nodes = []
    for node in payload["nodes"]:
        value = dict(node)
        value["repo"] = alias
        value["local_id"] = str(node["id"])
        value["id"] = prefix + str(node["id"])
        nodes.append(value)
    links = []
    for link in payload["links"]:
        value = dict(link)
        value["source"] = prefix + str(link["source"])
        value["target"] = prefix + str(link["target"])
        links.append(value)

    global_directory = Path(str(config["graphify_global_directory"]))
    global_directory.mkdir(parents=True)
    (global_directory / "global-graph.json").write_text(
        json.dumps(
            {
                "directed": False,
                "multigraph": False,
                "graph": {},
                "nodes": nodes,
                "links": links,
            }
        ),
        encoding="utf-8",
    )
    file_hash = hashlib.sha256(graph_path.read_bytes()).hexdigest()[:16]
    (global_directory / "global-manifest.json").write_text(
        json.dumps(
            {
                "version": 1,
                "repos": {
                    alias: {
                        "source_path": str(graph_path),
                        "node_count": len(nodes),
                        "edge_count": len(links),
                        "source_hash": file_hash,
                    }
                },
            }
        ),
        encoding="utf-8",
    )


def _healthy_fixture(tmp_path: Path) -> tuple:
    database = tmp_path / "knowledge.db"
    connection = _database(database)
    _insert(connection)
    connection.close()
    config = _config(tmp_path, database)
    build_life_graph(config)
    _write_global_graph(config)
    return config, _Store(database)


def test_life_graph_audit_rejects_missing_graph(tmp_path: Path) -> None:
    database = tmp_path / "knowledge.db"
    connection = _database(database)
    _insert(connection)
    connection.close()
    store = _Store(database)
    try:
        result = _life_graph_audit(_config(tmp_path, database), store)
    finally:
        store.close()

    assert result["ok"] is False
    assert result["exists"] is False
    assert "missing" in " ".join(result["errors"]).lower()


def test_life_graph_audit_rejects_stale_database_snapshot(tmp_path: Path) -> None:
    config, store = _healthy_fixture(tmp_path)
    try:
        _insert(store.connection, doc_id="doc-2")
        result = _life_graph_audit(config, store)
    finally:
        store.close()

    assert result["ok"] is False
    assert result["snapshot_current"] is False
    assert "snapshot" in " ".join(result["errors"]).lower()


def test_life_graph_audit_rejects_corrupt_graph(tmp_path: Path) -> None:
    config, store = _healthy_fixture(tmp_path)
    graph_path = (
        Path(str(config["life_graph_directory"])) / "graphify-out" / "graph.json"
    )
    graph_path.write_text("{not valid json", encoding="utf-8")
    os.chmod(str(graph_path), 0o600)
    try:
        result = _life_graph_audit(config, store)
    finally:
        store.close()

    assert result["ok"] is False
    assert result["validation"] is None
    assert "validation failed" in " ".join(result["errors"]).lower()


def test_life_graph_audit_accepts_current_private_global_merge(tmp_path: Path) -> None:
    config, store = _healthy_fixture(tmp_path)
    try:
        result = _life_graph_audit(config, store)
    finally:
        store.close()

    assert result["ok"] is True
    assert result["private_mode"] is True
    assert result["validation"]["dangling_endpoint_edges"] == 0
    assert result["validation"]["self_loop_edges"] == 0
    assert result["validation"]["secret_findings"] == 0
    assert result["snapshot_current"] is True
    assert result["freshness_ok"] is True
    assert result["global_manifest_ok"] is True
    assert result["global_graph_ok"] is True
    assert result["errors"] == []


def test_external_source_coverage_accepts_exact_enabled_inventories(
    monkeypatch,
) -> None:
    expected = {
        "email": {"email://private/message-id/1"},
        "browser_history": {"browser-history://chrome/default/2026-07-25/example"},
        "paperless": {
            "paperless://tower/documents/1",
            "paperless://tower/documents/2",
        },
        "homeassistant": {"homeassistant://home/config"},
        "unraid_inventory": {"unraid://tower/inventory"},
    }
    selected_source_types = {
        "email": "email",
        "browser-history": "browser_history",
        "paperless": "paperless",
        "homeassistant": "homeassistant",
        "unraid": "unraid_inventory",
    }

    class FakeStore:
        def source_uris(self, source_type: str) -> set:
            return set(expected[source_type])

    def fake_iter_sources(config: Dict[str, Any], selected: str):
        source_type = selected_source_types[selected]
        if selected == "email":
            assert config["remote_maildir"]["_inventory_only"] is True
        if selected == "paperless":
            assert config["paperless"]["fail_soft"] is False
        for source_uri in sorted(expected[source_type]):
            yield Document(source_type, source_uri, "title", "content")

    import zyrial_knowledge.verify as verify_module

    monkeypatch.setattr(verify_module, "iter_sources", fake_iter_sources)
    result = _external_source_coverage(
        {
            "remote_maildir": {"enabled": True, "host": "mail"},
            "chrome_history": {"enabled": True, "path": "/private/history"},
            "paperless": {"enabled": True, "host": "tower", "fail_soft": True},
            "homeassistant": {"enabled": True, "url": "http://home"},
            "unraid": {"enabled": True, "host": "tower"},
        },
        FakeStore(),
    )

    assert result["ok"] is True
    assert result["configured"] == 5
    assert result["enabled"] == 5
    assert set(result["sources"]) == set(expected)
    assert all(source["status"] == "ok" for source in result["sources"].values())


def test_email_coverage_normalizes_attachment_parts_without_requiring_ocr(
    monkeypatch,
) -> None:
    message_uri = "email://mail/message"
    attachment_base = message_uri + "/attachments/current"
    stale_attachment = message_uri + "/attachments/stale"

    class FakeStore:
        def source_uris(self, _source_type: str) -> set:
            return {
                message_uri,
                attachment_base + "/parts/1",
                attachment_base + "/parts/2",
            }

    def fake_iter_sources(config: Dict[str, Any], selected: str):
        assert selected == "email"
        assert config["remote_maildir"]["_inventory_only"] is True
        yield Document("email", message_uri, "message", "inventory")
        yield Document("email", attachment_base, "attachment", "inventory")

    import zyrial_knowledge.verify as verify_module

    monkeypatch.setattr(verify_module, "iter_sources", fake_iter_sources)
    result = _external_source_coverage(
        {"remote_maildir": {"enabled": True, "host": "mail"}},
        FakeStore(),
    )
    email = result["sources"]["email"]

    assert result["ok"] is True
    assert email["status"] == "ok"
    assert email["indexed_current"] == 3
    assert email["attachment_candidates"] == 1
    assert email["indexed_attachment_bases"] == 1
    assert email["stale_attachment_bases"] == 0
    assert stale_attachment not in json.dumps(result)


def test_external_source_coverage_reports_mismatch_without_source_uris(
    monkeypatch,
) -> None:
    private_missing_uri = "email://private/message-id/secret-missing"
    private_stale_uri = "email://private/message-id/secret-stale"

    class FakeStore:
        def source_uris(self, _source_type: str) -> set:
            return {private_stale_uri}

    def fake_iter_sources(_config: Dict[str, Any], _selected: str):
        yield Document("email", private_missing_uri, "title", "content")
        yield Document("email", private_missing_uri, "duplicate", "content")

    import zyrial_knowledge.verify as verify_module

    monkeypatch.setattr(verify_module, "iter_sources", fake_iter_sources)
    result = _external_source_coverage(
        {"remote_maildir": {"enabled": True, "host": "mail"}},
        FakeStore(),
    )
    serialized = json.dumps(result, sort_keys=True)

    assert result["ok"] is False
    assert result["sources"]["email"]["status"] == "coverage_mismatch"
    assert result["sources"]["email"]["missing"] == 1
    assert result["sources"]["email"]["indexed_stale"] == 1
    assert result["sources"]["email"]["duplicate_source_uris"] == 1
    assert private_missing_uri not in serialized
    assert private_stale_uri not in serialized


def test_external_source_coverage_combines_chrome_and_safari_inventory(
    monkeypatch,
) -> None:
    expected = {
        "browser-history://chrome/profile/2026-07-26/example.test",
        "browser-history://safari/profile/2026-07-26/example.test",
    }

    class FakeStore:
        def source_uris(self, source_type: str) -> set:
            assert source_type == "browser_history"
            return set(expected)

    def fake_iter_sources(config: Dict[str, Any], selected: str):
        assert selected == "browser-history"
        assert config["chrome_history"]["enabled"] is True
        assert config["apple_safari_history"]["enabled"] is True
        for source_uri in sorted(expected):
            yield Document("browser_history", source_uri, "title", "content")

    import zyrial_knowledge.verify as verify_module

    monkeypatch.setattr(verify_module, "iter_sources", fake_iter_sources)
    result = _external_source_coverage(
        {
            "chrome_history": {"enabled": True, "path": "/private/chrome"},
            "apple_safari_history": {
                "enabled": True,
                "path": "/private/safari",
            },
        },
        FakeStore(),
    )

    assert result["ok"] is True
    assert result["configured"] == 2
    assert result["enabled"] == 2
    assert result["sources"]["browser_history"]["discovered"] == 2


def test_external_source_coverage_reports_only_safe_error_type(monkeypatch) -> None:
    private_diagnostic = "Bearer secret-value-at-private-host"

    class FakeStore:
        def source_uris(self, _source_type: str) -> set:
            return set()

    def fake_iter_sources(_config: Dict[str, Any], _selected: str):
        raise RuntimeError(private_diagnostic)
        yield

    import zyrial_knowledge.verify as verify_module

    monkeypatch.setattr(verify_module, "iter_sources", fake_iter_sources)
    result = _external_source_coverage(
        {"paperless": {"enabled": True, "host": "tower", "fail_soft": False}},
        FakeStore(),
    )
    serialized = json.dumps(result, sort_keys=True)

    assert result["ok"] is False
    assert result["sources"]["paperless"]["status"] == "source_error"
    assert result["sources"]["paperless"]["error_type"] == "RuntimeError"
    assert private_diagnostic not in serialized


def test_external_source_coverage_reports_safe_apple_diagnostic(
    monkeypatch,
) -> None:
    def denied_notes(
        _settings: Dict[str, Any],
        diagnostics: List[Dict[str, Any]],
    ):
        diagnostics.append(
            {
                "source": "apple_notes",
                "status": "unavailable",
                "code": "access_denied",
                "private": "/Users/private/Notes",
            }
        )
        return iter(())

    import zyrial_knowledge.verify as verify_module

    monkeypatch.setitem(
        verify_module.DIAGNOSTIC_SOURCE_ITERATORS,
        "apple_notes",
        denied_notes,
    )

    class FakeStore:
        def source_uris(self, source_type: str) -> set:
            assert source_type == "apple_notes"
            return set()

    result = _external_source_coverage(
        {"apple_notes": {"enabled": True, "path": "/private/notes"}},
        FakeStore(),
    )
    serialized = json.dumps(result, sort_keys=True)

    assert result["ok"] is False
    assert result["sources"]["apple_notes"]["status"] == "source_error"
    assert result["sources"]["apple_notes"]["error_type"] == "SourceDiagnostic"
    assert result["sources"]["apple_notes"]["diagnostic_codes"] == [
        "access_denied"
    ]
    assert "/Users/private/Notes" not in serialized


def test_external_source_coverage_rejects_empty_enabled_source(monkeypatch) -> None:
    class FakeStore:
        def source_uris(self, _source_type: str) -> set:
            return set()

    def empty_iter_sources(_config: Dict[str, Any], _selected: str):
        return
        yield

    import zyrial_knowledge.verify as verify_module

    monkeypatch.setattr(verify_module, "iter_sources", empty_iter_sources)
    result = _external_source_coverage(
        {"homeassistant": {"enabled": True, "url": "http://home"}},
        FakeStore(),
    )

    assert result["ok"] is False
    assert result["sources"]["homeassistant"]["status"] == "empty_source"
    assert result["sources"]["homeassistant"]["discovered"] == 0
    assert result["sources"]["homeassistant"]["missing"] == 0


def test_external_source_coverage_accepts_explicitly_expected_empty_source(
    monkeypatch,
) -> None:
    class FakeStore:
        def source_uris(self, _source_type: str) -> set:
            return set()

    def empty_iter_sources(_config: Dict[str, Any], _selected: str):
        return
        yield

    import zyrial_knowledge.verify as verify_module

    monkeypatch.setattr(verify_module, "iter_sources", empty_iter_sources)
    result = _external_source_coverage(
        {
            "apple_messages": {
                "enabled": True,
                "allow_empty": True,
                "database": "/private/messages",
            }
        },
        FakeStore(),
    )

    source = result["sources"]["apple_messages"]
    assert result["ok"] is True
    assert source["ok"] is True
    assert source["status"] == "expected_empty"
    assert source["allow_empty"] is True


def test_external_source_coverage_ignores_unconfigured_and_accepts_disabled(
    monkeypatch,
) -> None:
    def unexpected_iter_sources(*_args: Any, **_kwargs: Any):
        raise AssertionError("disabled sources must not be read")
        yield

    import zyrial_knowledge.verify as verify_module

    monkeypatch.setattr(verify_module, "iter_sources", unexpected_iter_sources)

    class FakeStore:
        def source_uris(self, _source_type: str) -> set:
            raise AssertionError("disabled sources must not query the store")

    result = _external_source_coverage(
        {"homeassistant": {"enabled": False, "url": "http://home"}},
        FakeStore(),
    )

    assert result == {
        "ok": True,
        "configured": 1,
        "enabled": 0,
        "sources": {
            "homeassistant": {
                "ok": True,
                "enabled": False,
                "status": "disabled",
            }
        },
    }


def test_verify_ok_requires_life_graph_audit(monkeypatch, tmp_path: Path) -> None:
    class FakeEmbeddings:
        def __init__(self, *_args: Any, **_kwargs: Any) -> None:
            pass

        def health(self) -> Dict[str, Any]:
            return {"reachable": True, "dimensions": 2}

        def embed_query(self, _query: str) -> list:
            return [0.0, 0.0]

    class FakeStore:
        def __init__(self, *_args: Any, **_kwargs: Any) -> None:
            pass

        def stats(self) -> Dict[str, Any]:
            return {
                "by_source": {"document": 1},
                "last_indexed_at": time.time(),
            }

        def integrity(self) -> Dict[str, Any]:
            return {"ok": True}

        def secret_audit(self) -> Dict[str, Any]:
            return {"ok": True}

        def search(self, *_args: Any, **_kwargs: Any) -> list:
            return [
                {
                    "title": "Life Graph",
                    "content": "verified",
                    "source_type": "document",
                    "source_uri": "knowledge://test",
                }
            ]

        def close(self) -> None:
            pass

    import zyrial_knowledge.verify as verify_module

    monkeypatch.setattr(verify_module, "OllamaEmbeddings", FakeEmbeddings)
    monkeypatch.setattr(verify_module, "KnowledgeStore", FakeStore)
    monkeypatch.setattr(
        verify_module, "_document_coverage", lambda *_args: {"ok": True}
    )
    monkeypatch.setattr(
        verify_module, "_ocr_document_coverage", lambda *_args: {"ok": True}
    )
    monkeypatch.setattr(
        verify_module, "_session_coverage", lambda *_args: {"ok": True}
    )
    monkeypatch.setattr(
        verify_module, "_external_source_coverage", lambda *_args: {"ok": True}
    )
    monkeypatch.setattr(
        verify_module, "_life_graph_audit", lambda *_args: {"ok": False}
    )
    config = {
        "database": str(tmp_path / "ignored.db"),
        "embedding_model": "mock",
        "verification_queries": [
            {"query": "Life Graph", "expected_terms": ["verified"]}
        ],
    }

    result = verify(config)

    assert result["life_graph"] == {"ok": False}
    assert result["ok"] is False

    monkeypatch.setattr(
        verify_module, "_external_source_coverage", lambda *_args: {"ok": False}
    )
    monkeypatch.setattr(
        verify_module, "_life_graph_audit", lambda *_args: {"ok": True}
    )

    external_result = verify(config)

    assert external_result["life_graph"] == {"ok": True}
    assert external_result["external_source_coverage"] == {"ok": False}
    assert external_result["ok"] is False

import json
import os
import sqlite3
from pathlib import Path
from typing import Any, Dict

import pytest

from zyrial_knowledge.life_graph import build_life_graph, validate_life_graph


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
    doc_id: str,
    title: str,
    content: str,
    source_type: str = "session_codex",
    project: str = "Demo-OS",
    session_id: str = "session-1",
    timestamp: float = 1767225600.0,
) -> None:
    connection.execute(
        """
        INSERT INTO documents(
            id, source_type, source_uri, title, project, session_id,
            created_at, modified_at, content_hash, redactions, indexed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            doc_id,
            source_type,
            "/original/does-not-need-to-exist/%s.md" % doc_id,
            title,
            project,
            session_id,
            timestamp,
            timestamp,
            "document-hash-%s" % doc_id,
            content.count("[REDACTED_"),
            timestamp + 10,
        ),
    )
    connection.execute(
        """
        INSERT INTO chunks(
            document_id, chunk_index, content, content_hash,
            title, source_type, project
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            doc_id,
            0,
            content,
            "chunk-hash-%s" % doc_id,
            title,
            source_type,
            project,
        ),
    )
    connection.commit()


def _config(tmp_path: Path, database: Path) -> Dict[str, Any]:
    return {
        "database": str(database),
        "life_graph_directory": str(tmp_path / "life-graph"),
        "life_graph_excerpt_chars": 120,
        "life_graph_topics_per_document": 3,
        "life_graph_max_topics": 32,
    }


def test_build_is_deterministic_private_and_fully_provenanced(tmp_path: Path) -> None:
    database = tmp_path / "knowledge.db"
    connection = _database(database)
    _insert(
        connection,
        "doc-a",
        "Business Planung",
        "Business Planung verbindet Kundenportal und Beratung. "
        "api_key=[REDACTED_SECRET] bleibt als redigierter Beleg sichtbar.",
    )
    _insert(
        connection,
        "doc-b",
        "Private Reiseplanung",
        "Reiseplanung und Familienurlaub werden gemeinsam organisiert.",
        source_type="document",
        project="Privat",
        session_id="",
    )
    connection.close()

    config = _config(tmp_path, database)
    first = build_life_graph(config)
    graph_path = Path(first["graph"])
    first_bytes = graph_path.read_bytes()
    second = build_life_graph(config)
    graph = json.loads(graph_path.read_text(encoding="utf-8"))

    assert graph_path.read_bytes() == first_bytes
    assert first["file_sha256"] == second["file_sha256"]
    assert first["source_snapshot_hash"] == second["source_snapshot_hash"]
    assert first["graph_content_hash"] == second["graph_content_hash"]
    assert first["documents"] == 2
    assert first["chunks"] == 2
    assert first["validation"]["ok"] is True
    assert first["source_snapshot_hash"] == graph["graph"]["snapshot"]["source_snapshot_hash"]
    assert first["graph_content_hash"] == graph["graph"]["graph_content_hash"]

    node_types = {node["node_type"] for node in graph["nodes"]}
    assert {
        "root", "source_type", "project", "session", "document",
        "evidence_chunk", "period", "topic",
    }.issubset(node_types)
    assert all(item["source_file"].startswith("knowledge://") for item in graph["nodes"])
    assert all(item["source_file"].startswith("knowledge://") for item in graph["links"])
    assert not any("content" in node or "raw_content" in node for node in graph["nodes"])
    evidence = [node for node in graph["nodes"] if node["node_type"] == "evidence_chunk"]
    assert any("[REDACTED_SECRET]" in node["label"] for node in evidence)
    assert all(len(node["label"]) <= 120 for node in evidence)
    assert all(
        {
            "source_type", "source_uri", "project", "session_id", "document_id",
            "chunk_index", "content_hash", "created_at", "modified_at", "indexed_at",
        }.issubset(node)
        for node in evidence
    )

    assert (os.stat(config["life_graph_directory"]).st_mode & 0o777) == 0o700
    assert (os.stat(graph_path.parent).st_mode & 0o777) == 0o700
    assert (os.stat(graph_path).st_mode & 0o777) == 0o600


def test_rebuild_removes_stale_database_entities(tmp_path: Path) -> None:
    database = tmp_path / "knowledge.db"
    connection = _database(database)
    _insert(connection, "keep", "Bleibt", "Projektwissen bleibt erhalten.")
    _insert(connection, "stale", "Entfernen", "Veraltetes Projektwissen verschwindet.")
    config = _config(tmp_path, database)
    first = build_life_graph(config)
    first_graph = json.loads(Path(first["graph"]).read_text(encoding="utf-8"))
    stale_ids = {
        node["id"]
        for node in first_graph["nodes"]
        if node.get("document_id") == "stale"
    }
    assert stale_ids

    connection.execute("DELETE FROM documents WHERE id='stale'")
    connection.commit()
    connection.close()
    second = build_life_graph(config)
    second_graph = json.loads(Path(second["graph"]).read_text(encoding="utf-8"))
    second_ids = {node["id"] for node in second_graph["nodes"]}

    assert stale_ids.isdisjoint(second_ids)
    assert second["documents"] == 1
    assert second["chunks"] == 1
    assert second["stale_nodes_removed"] >= len(stale_ids)
    assert second_graph["graph"]["snapshot"]["documents"] == 1


def test_compact_mode_omits_only_evidence_nodes_and_edges(tmp_path: Path) -> None:
    database = tmp_path / "knowledge.db"
    connection = _database(database)
    _insert(
        connection,
        "doc-a",
        "Business Planung",
        "Kundenportal Beratung Automatisierung Projektwissen.",
    )
    _insert(
        connection,
        "doc-b",
        "Private Reiseplanung",
        "Familienurlaub Reiseplanung Organisation.",
        source_type="document",
        project="Privat",
        session_id="",
    )
    connection.close()

    full_config = _config(tmp_path, database)
    full = build_life_graph(full_config)
    full_graph = json.loads(Path(full["graph"]).read_text(encoding="utf-8"))

    compact_config = dict(full_config)
    compact_config["life_graph_include_evidence_nodes"] = False
    compact = build_life_graph(compact_config)
    compact_graph = json.loads(Path(compact["graph"]).read_text(encoding="utf-8"))

    assert full["include_evidence_nodes"] is True
    assert compact["include_evidence_nodes"] is False
    assert full_graph["graph"]["include_evidence_nodes"] is True
    assert compact_graph["graph"]["include_evidence_nodes"] is False
    assert full["documents"] == compact["documents"] == 2
    assert full["chunks"] == compact["chunks"] == 2
    assert full["source_snapshot_hash"] == compact["source_snapshot_hash"]
    assert full["graph_content_hash"] != compact["graph_content_hash"]
    assert compact["validation"]["ok"] is True
    assert compact["node_counts"].get("evidence_chunk", 0) == 0
    assert compact["relation_counts"].get("has_evidence", 0) == 0
    assert not any(
        node["node_type"] == "evidence_chunk"
        for node in compact_graph["nodes"]
    )
    assert not any(
        link["relation"] == "has_evidence"
        for link in compact_graph["links"]
    )

    compact_node_types = {
        node["node_type"] for node in compact_graph["nodes"]
    }
    assert {
        "root",
        "source_type",
        "project",
        "session",
        "document",
        "period",
        "topic",
    }.issubset(compact_node_types)
    compact_relations = {
        link["relation"] for link in compact_graph["links"]
    }
    assert {
        "contains_source_type",
        "contains_project",
        "contains_session",
        "contains_document",
        "contains_period",
        "active_in",
        "contains_topic",
        "about",
    }.issubset(compact_relations)
    assert all(
        item["source_file"].startswith("knowledge://")
        for item in compact_graph["nodes"] + compact_graph["links"]
    )


@pytest.mark.parametrize("include_evidence_nodes", [True, False])
def test_live_secret_fails_closed_and_preserves_previous_graph(
    tmp_path: Path,
    include_evidence_nodes: bool,
) -> None:
    database = tmp_path / "knowledge.db"
    connection = _database(database)
    _insert(connection, "safe", "Sicher", "Nur bereits [REDACTED_SECRET] Daten.")
    config = _config(tmp_path, database)
    config["life_graph_include_evidence_nodes"] = include_evidence_nodes
    summary = build_life_graph(config)
    graph_path = Path(summary["graph"])
    safe_bytes = graph_path.read_bytes()

    _insert(
        connection,
        "unsafe",
        "Unsicher",
        "api_key=synthetic_test_value_1 darf niemals exportiert werden.",
    )
    connection.close()
    with pytest.raises(ValueError, match="secret"):
        build_life_graph(config)

    assert graph_path.read_bytes() == safe_bytes
    assert b"synthetic_test_value_1" not in graph_path.read_bytes()


@pytest.mark.parametrize("defect", ["duplicate", "dangling", "self_loop"])
def test_validation_rejects_graph_integrity_defects(
    tmp_path: Path, defect: str
) -> None:
    database = tmp_path / "knowledge.db"
    connection = _database(database)
    _insert(connection, "doc", "Integrität", "Integritaet und Nachweis funktionieren.")
    connection.close()
    summary = build_life_graph(_config(tmp_path, database))
    graph = json.loads(Path(summary["graph"]).read_text(encoding="utf-8"))
    graph["graph"].pop("graph_content_hash", None)

    if defect == "duplicate":
        graph["nodes"].append(dict(graph["nodes"][0]))
    elif defect == "dangling":
        graph["links"][0]["target"] = "missing-node"
    else:
        graph["links"][0]["target"] = graph["links"][0]["source"]

    with pytest.raises(ValueError):
        validate_life_graph(graph)

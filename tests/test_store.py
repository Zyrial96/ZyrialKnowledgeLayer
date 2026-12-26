import json
import sqlite3
import time
from pathlib import Path
from typing import List, Sequence

import pytest

from zyrial_knowledge.indexer import exclusive_lock
from zyrial_knowledge.life_graph import build_life_graph
from zyrial_knowledge.models import Document
from zyrial_knowledge.store import (
    EmbeddingBatchRejected,
    KnowledgeStore,
    OllamaEmbeddings,
    chunk_text,
    document_id,
    sample_embedding_text,
)


class FakeEmbeddings:
    def __init__(self) -> None:
        self.calls: List[List[str]] = []

    def embed_documents(self, values: Sequence[str]) -> List[List[float]]:
        self.calls.append(list(values))
        return [[1.0, 0.0, 0.0, 0.0] for _value in values]


def test_chunk_text_preserves_overlap() -> None:
    value = "A" * 80 + "\n\n" + "B" * 80 + "\n\n" + "C" * 80
    chunks = chunk_text(value, 100, 10)
    assert len(chunks) >= 2
    assert all(chunks)


def test_chunk_text_empty() -> None:
    assert chunk_text("  \n", 100, 10) == []


def test_embedding_sample_covers_beginning_middle_and_end() -> None:
    value = "BEGIN-" + ("A" * 150) + "-MIDDLE-" + ("B" * 150) + "-END"

    sampled = sample_embedding_text(value, 90)

    assert len(sampled) == 90
    assert sampled.startswith("BEGIN-")
    assert "MIDDLE" in sampled
    assert sampled.endswith("-END")
    assert sample_embedding_text(value, 0) == value
    assert sample_embedding_text(value, len(value)) == value


def test_store_upsert_search_and_integrity(tmp_path: Path) -> None:
    store = KnowledgeStore(tmp_path / "knowledge.db", 4)
    try:
        document = Document(
            source_type="document",
            source_uri="/tmp/demo-os.md",
            title="Business OS",
            content="Das Beraterportal und Kundenportal gehoeren zum Demo-OS.",
        )
        result = store.upsert(document, FakeEmbeddings(), 3200, 320, 8)
        assert result == {"updated": 1, "skipped": 0, "chunks": 1, "redactions": 0}
        matches = store.search(
            "Business OS Kundenportal", [1.0, 0.0, 0.0, 0.0], limit=3
        )
        assert matches[0]["source_uri"] == "/tmp/demo-os.md"
        assert store.integrity()["ok"] is True
        assert store.routine_integrity()["ok"] is True
        assert store.routine_integrity()["check_mode"] == "row-counts"
        assert store.routine_integrity()["sqlite_integrity"] == "deferred"
        assert store.health_integrity()["ok"] is True
        secret_audit = store.secret_audit()
        assert secret_audit["ok"] is True
        assert secret_audit["complete"] is True
        assert secret_audit["scanned_chunks"] == 1
        bounded_audit = store.secret_audit(max_chunks=1)
        assert bounded_audit["ok"] is True
        assert bounded_audit["complete"] is False
        assert bounded_audit["scanned_chunks"] == 1
    finally:
        store.close()


def test_upsert_redacts_all_persisted_text_and_repairs_legacy_metadata(
    tmp_path: Path,
) -> None:
    database = tmp_path / "knowledge.db"
    store = KnowledgeStore(database, 4)
    embedder = FakeEmbeddings()
    secret = "synthetic-title-secret-123456"
    document = Document(
        source_type="email",
        source_uri="email://example/message?password=" + secret,
        title="Password: " + secret,
        content="Der eigentliche Nachrichteninhalt ist unkritisch.",
        project="api_key=" + secret,
        session_id="access_token=" + secret,
        metadata={
            "nested": [
                {"client_secret": "client_secret=" + secret},
            ],
        },
    )
    original_id = document_id(document)
    graph_directory = tmp_path / "life-graph"
    try:
        first = store.upsert(document, embedder, 3200, 320, 8)
        assert first["updated"] == 1
        assert first["redactions"] == 5

        stored = store.connection.execute(
            "SELECT id, source_uri, title, project, session_id, metadata_json "
            "FROM documents"
        ).fetchone()
        chunk = store.connection.execute(
            "SELECT title, project FROM chunks"
        ).fetchone()
        fts = store.connection.execute(
            "SELECT title, project FROM chunks_fts"
        ).fetchone()
        assert stored[0] == original_id
        assert secret not in "|".join(str(value) for value in stored[1:])
        assert secret not in "|".join(str(value) for value in chunk)
        assert secret not in "|".join(str(value) for value in fts)
        assert "[REDACTED_SECRET]" in json.dumps(json.loads(stored[5]))

        graph = build_life_graph(
            {
                "database": str(database),
                "life_graph_directory": str(graph_directory),
                "life_graph_excerpt_chars": 120,
                "life_graph_topics_per_document": 3,
                "life_graph_max_topics": 32,
            }
        )
        graph_bytes = Path(graph["graph"]).read_bytes()
        assert secret.encode() not in graph_bytes

        # Simulate a legacy row whose content hash is current but whose title
        # was persisted before metadata redaction was enforced.
        unsafe_title = "Password: " + secret
        chunk_id = int(store.connection.execute("SELECT id FROM chunks").fetchone()[0])
        with store.connection:
            store.connection.execute(
                "UPDATE documents SET title=? WHERE id=?",
                (unsafe_title, original_id),
            )
            store.connection.execute(
                "UPDATE chunks SET title=? WHERE id=?",
                (unsafe_title, chunk_id),
            )
            store.connection.execute(
                "DELETE FROM chunks_fts WHERE rowid=?",
                (chunk_id,),
            )
            store.connection.execute(
                "INSERT INTO chunks_fts(rowid, content, title, source_type, project) "
                "SELECT id, content, ?, source_type, project FROM chunks WHERE id=?",
                (unsafe_title, chunk_id),
            )

        maintenance = store.repair_persisted_metadata()
        assert maintenance == {"documents": 1, "chunks": 1, "redactions": 1}
        assert secret not in store.connection.execute(
            "SELECT title FROM documents"
        ).fetchone()[0]
        assert secret not in store.connection.execute(
            "SELECT title FROM chunks_fts"
        ).fetchone()[0]

        # Recreate the same legacy condition to prove that the normal upsert
        # path also repairs metadata despite an identical content hash.
        with store.connection:
            store.connection.execute(
                "UPDATE documents SET title=? WHERE id=?",
                (unsafe_title, original_id),
            )
            store.connection.execute(
                "UPDATE chunks SET title=? WHERE id=?",
                (unsafe_title, chunk_id),
            )
            store.connection.execute(
                "DELETE FROM chunks_fts WHERE rowid=?",
                (chunk_id,),
            )
            store.connection.execute(
                "INSERT INTO chunks_fts(rowid, content, title, source_type, project) "
                "SELECT id, content, ?, source_type, project FROM chunks WHERE id=?",
                (unsafe_title, chunk_id),
            )

        repaired = store.upsert(document, embedder, 3200, 320, 8)
        assert repaired["updated"] == 1
        assert repaired["skipped"] == 0
        assert secret not in store.connection.execute(
            "SELECT title FROM documents"
        ).fetchone()[0]
        assert secret not in store.connection.execute(
            "SELECT title FROM chunks"
        ).fetchone()[0]
        assert secret not in store.connection.execute(
            "SELECT title FROM chunks_fts"
        ).fetchone()[0]
        repaired_graph = build_life_graph(
            {
                "database": str(database),
                "life_graph_directory": str(graph_directory),
                "life_graph_excerpt_chars": 120,
                "life_graph_topics_per_document": 3,
                "life_graph_max_topics": 32,
            }
        )
        assert repaired_graph["validation"]["ok"] is True
        assert secret.encode() not in Path(repaired_graph["graph"]).read_bytes()
    finally:
        store.close()


def test_integrity_detects_missing_vector_and_fts_shadow_rows(tmp_path: Path) -> None:
    store = KnowledgeStore(tmp_path / "knowledge.db", 4)
    try:
        document = Document(
            source_type="document",
            source_uri="/tmp/integrity.md",
            title="Integrity",
            content="Dieser Datensatz prueft die Indexintegritaet.",
        )
        store.upsert(document, FakeEmbeddings(), 3200, 320, 8)
        chunk_id = int(store.connection.execute("SELECT id FROM chunks").fetchone()[0])

        store.connection.execute(
            "DELETE FROM chunk_vectors WHERE rowid=?",
            (chunk_id,),
        )
        store.connection.execute(
            "DELETE FROM chunks_fts WHERE rowid=?",
            (chunk_id,),
        )

        result = store.integrity()
        assert result["missing_vectors"] == 1
        assert result["missing_fts_rows"] == 1
        assert result["ok"] is False
        routine_result = store.routine_integrity()
        assert routine_result["missing_vectors"] == 1
        assert routine_result["missing_fts_rows"] == 1
        assert routine_result["ok"] is False
    finally:
        store.close()


def test_fulltext_search_uses_bm25_and_preserves_provenance(
    tmp_path: Path,
) -> None:
    store = KnowledgeStore(tmp_path / "knowledge.db", 4)
    try:
        store.upsert_many(
            [
                Document(
                    source_type="document",
                    source_uri="/tmp/primary.md",
                    title="Kundenportal",
                    content=(
                        "Das Kundenportal verbindet Beratung und Kundenportal "
                        "mit dokumentierten Arbeitsablaeufen."
                    ),
                    project="Demo-OS",
                    session_id="session-primary",
                    metadata={"origin": "test"},
                ),
                Document(
                    source_type="email",
                    source_uri="email://example/secondary",
                    title="Kurze Nachricht",
                    content="Das Kundenportal wurde erwaehnt.",
                    project="Mail",
                    session_id="session-secondary",
                ),
            ],
            FakeEmbeddings(),
            3200,
            320,
            8,
        )

        results = store.search_fulltext("Kundenportal", limit=2)

        assert len(results) == 2
        assert results[0]["source_uri"] == "/tmp/primary.md"
        assert results[0]["distance"] == -1.0
        assert results[0]["project"] == "Demo-OS"
        assert results[0]["session_id"] == "session-primary"
        assert results[0]["metadata"] == {"origin": "test"}
        assert {
            "score",
            "distance",
            "title",
            "source_type",
            "source_uri",
            "project",
            "session_id",
            "chunk_index",
            "created_at",
            "modified_at",
            "redactions",
            "content",
            "metadata",
        } == set(results[0])
        email_only = store.search_fulltext(
            "Kundenportal",
            limit=2,
            source_type="email",
        )
        assert [result["source_type"] for result in email_only] == ["email"]
    finally:
        store.close()


def test_fulltext_search_falls_back_to_safe_quoted_terms(
    tmp_path: Path,
) -> None:
    store = KnowledgeStore(tmp_path / "knowledge.db", 4)
    try:
        store.upsert(
            Document(
                source_type="document",
                source_uri="/tmp/fallback.md",
                title="Fallback",
                content="Das Kundenportal bleibt auch bei fehlerhafter Suchsyntax auffindbar.",
            ),
            FakeEmbeddings(),
            3200,
            320,
            8,
        )

        results = store.search_fulltext("Kundenportal AND (", limit=1)

        assert len(results) == 1
        assert results[0]["source_uri"] == "/tmp/fallback.md"
    finally:
        store.close()


def test_document_file_current_uses_mtime_and_size(tmp_path: Path) -> None:
    store = KnowledgeStore(tmp_path / "knowledge.db", 4)
    try:
        document = Document(
            source_type="document",
            source_uri="/tmp/current.md",
            title="Current",
            content="Inhalt",
            modified_at=123.5,
            metadata={"size": 42},
        )
        store.upsert(document, FakeEmbeddings(), 3200, 320, 8)
        assert store.document_file_is_current("/tmp/current.md", 123.5, 42) is True
        assert store.document_file_is_current("/tmp/current.md", 124.0, 42) is False
        assert store.document_file_is_current("/tmp/current.md", 123.5, 43) is False
    finally:
        store.close()


def test_store_upsert_many_batches_across_documents(tmp_path: Path) -> None:
    store = KnowledgeStore(tmp_path / "knowledge.db", 4)
    embedder = FakeEmbeddings()
    documents = [
        Document(
            source_type="email",
            source_uri="email://example/%d" % index,
            title="Mail %d" % index,
            content="Nachricht %d" % index,
        )
        for index in range(10)
    ]
    try:
        results = store.upsert_many(documents, embedder, 3200, 320, 8)
        assert len(results) == 10
        assert sum(result["updated"] for result in results) == 10
        assert [len(call) for call in embedder.calls] == [8, 2]
        assert [
            value for call in embedder.calls for value in call
        ] == ["Nachricht %d" % index for index in range(10)]
        assert store.integrity()["ok"] is True
    finally:
        store.close()


def test_store_reuses_embeddings_for_unchanged_chunks(tmp_path: Path) -> None:
    store = KnowledgeStore(tmp_path / "knowledge.db", 4)
    embedder = FakeEmbeddings()
    original = Document(
        source_type="session_codex",
        source_uri="/tmp/append-only-session.jsonl",
        title="Append-only session",
        content=("A" * 10) + ("B" * 10),
    )
    extended = Document(
        source_type=original.source_type,
        source_uri=original.source_uri,
        title=original.title,
        content=original.content + ("C" * 10),
    )
    try:
        store.upsert(original, embedder, 10, 0, 8)
        assert embedder.calls == [[("A" * 10), ("B" * 10)]]

        embedder.calls.clear()
        result = store.upsert(extended, embedder, 10, 0, 8)

        assert result["updated"] == 1
        assert embedder.calls == [[("C" * 10)]]
        assert store.connection.execute("SELECT COUNT(*) FROM chunks").fetchone()[0] == 3
        assert store.integrity()["ok"] is True
    finally:
        store.close()


def test_embedding_sampling_keeps_full_chunk_and_fts_content(
    tmp_path: Path,
) -> None:
    store = KnowledgeStore(tmp_path / "knowledge.db", 4)
    embedder = FakeEmbeddings()
    content = "BEGIN-" + ("A" * 150) + "-MIDDLE-" + ("B" * 150) + "-END"
    try:
        result = store.upsert(
            Document(
                source_type="paperless",
                source_uri="paperless://documents/1",
                title="Grosses OCR-Dokument",
                content=content,
            ),
            embedder,
            1000,
            0,
            8,
            embedding_chars=90,
        )

        assert result["chunks"] == 1
        assert len(embedder.calls) == 1
        assert len(embedder.calls[0]) == 1
        embedding_input = embedder.calls[0][0]
        assert len(embedding_input) == 90
        assert embedding_input.startswith("BEGIN-")
        assert "MIDDLE" in embedding_input
        assert embedding_input.endswith("-END")
        stored_content = store.connection.execute(
            "SELECT content FROM chunks"
        ).fetchone()[0]
        fts_content = store.connection.execute(
            "SELECT content FROM chunks_fts"
        ).fetchone()[0]
        assert stored_content == content
        assert fts_content == content
    finally:
        store.close()


def test_embedding_sampling_can_be_limited_by_source(
    tmp_path: Path,
) -> None:
    store = KnowledgeStore(tmp_path / "knowledge.db", 4)
    embedder = FakeEmbeddings()
    paperless_content = "P" * 120
    email_content = "E" * 120
    documents = [
        Document(
            source_type="paperless",
            source_uri="paperless://documents/2",
            title="Paperless",
            content=paperless_content,
        ),
        Document(
            source_type="email",
            source_uri="email://example/1",
            title="Email",
            content=email_content,
        ),
    ]
    try:
        store.upsert_many(
            documents,
            embedder,
            1000,
            0,
            8,
            embedding_chars_by_source={"paperless": 60},
        )

        embedding_inputs = [
            value for call in embedder.calls for value in call
        ]
        assert len(embedding_inputs[0]) == 60
        assert embedding_inputs[1] == email_content
        stored = {
            row[0]: row[1]
            for row in store.connection.execute(
                "SELECT source_type, content FROM chunks"
            )
        }
        assert stored == {
            "paperless": paperless_content,
            "email": email_content,
        }
    finally:
        store.close()


def test_read_only_store_stays_available_during_writer_transaction(
    tmp_path: Path,
) -> None:
    database = tmp_path / "knowledge.db"
    writer = KnowledgeStore(database, 4)
    reader = None
    try:
        writer.upsert(
            Document(
                source_type="document",
                source_uri="/tmp/committed.md",
                title="Committed",
                content="Sichtbarer, festgeschriebener Inhalt.",
            ),
            FakeEmbeddings(),
            3200,
            320,
            8,
        )
        writer.connection.execute("BEGIN IMMEDIATE")
        writer.connection.execute(
            "UPDATE documents SET raw_chars=999 WHERE source_uri=?",
            ("/tmp/committed.md",),
        )

        started = time.monotonic()
        with exclusive_lock(database.with_suffix(".lock")):
            dimensions = KnowledgeStore.stored_dimensions(database, timeout=0.1)
            reader = KnowledgeStore(
                database,
                dimensions,
                read_only=True,
                timeout=0.1,
            )
            stats = reader.stats()
        duration = time.monotonic() - started

        assert duration < 1.0
        assert stats["documents"] == 1
        assert stats["dimensions"] == 4
        committed_raw_chars = reader.connection.execute(
            "SELECT raw_chars FROM documents WHERE source_uri=?",
            ("/tmp/committed.md",),
        ).fetchone()[0]
        assert committed_raw_chars != 999
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            reader.connection.execute("DELETE FROM documents")
    finally:
        if writer.connection.in_transaction:
            writer.connection.rollback()
        if reader is not None:
            reader.close()
        writer.close()


def test_read_only_store_requires_initialized_database(tmp_path: Path) -> None:
    with pytest.raises(RuntimeError, match="does not exist"):
        KnowledgeStore(tmp_path / "missing.db", 4, read_only=True)


def test_read_only_store_never_runs_schema_initialization(tmp_path: Path) -> None:
    database = tmp_path / "partial.db"
    connection = sqlite3.connect(str(database))
    try:
        connection.execute(
            "CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        )
        connection.execute(
            "INSERT INTO metadata(key, value) VALUES('embedding_dimensions', '4')"
        )
        connection.commit()
    finally:
        connection.close()

    with pytest.raises(RuntimeError, match="schema is incomplete"):
        KnowledgeStore(database, 4, read_only=True)

    connection = sqlite3.connect(str(database))
    try:
        tables = {
            str(row[0])
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
    finally:
        connection.close()
    assert tables == {"metadata"}

    writer = KnowledgeStore(database, 4)
    try:
        assert writer.stats()["documents"] == 0
        assert writer.health_integrity()["ok"] is True
    finally:
        writer.close()


def test_ollama_embeddings_splits_rejected_batches(monkeypatch: object) -> None:
    embedder = OllamaEmbeddings("http://127.0.0.1:11434", "test-model")
    calls: List[List[str]] = []

    def fake_request(values: Sequence[str]) -> List[List[float]]:
        calls.append(list(values))
        if len(values) > 2:
            raise EmbeddingBatchRejected("batch too large")
        return [[float(len(value))] for value in values]

    monkeypatch.setattr(embedder, "_request", fake_request)  # type: ignore[attr-defined]
    result = embedder.embed_documents(["a", "bb", "ccc", "dddd", "eeeee"])

    assert result == [[1.0], [2.0], [3.0], [4.0], [5.0]]
    assert calls == [
        ["a", "bb", "ccc", "dddd", "eeeee"],
        ["a", "bb"],
        ["ccc", "dddd", "eeeee"],
        ["ccc"],
        ["dddd", "eeeee"],
    ]


def test_ollama_embeddings_shortens_a_rejected_dense_chunk(
    monkeypatch: object,
) -> None:
    embedder = OllamaEmbeddings("http://127.0.0.1:11434", "test-model")
    lengths: List[int] = []

    def fake_request(values: Sequence[str]) -> List[List[float]]:
        lengths.append(len(values[0]))
        if len(values[0]) > 1000:
            raise EmbeddingBatchRejected("input too dense")
        return [[42.0]]

    monkeypatch.setattr(embedder, "_request", fake_request)  # type: ignore[attr-defined]
    assert embedder.embed_documents(["X" * 4800]) == [[42.0]]
    assert lengths == [4800, 2405, 1207, 608]


def test_ollama_probe_does_not_request_an_embedding(monkeypatch: object) -> None:
    embedder = OllamaEmbeddings("http://127.0.0.1:11434", "test-model")
    urls: List[str] = []

    class FakeResponse:
        def __enter__(self) -> "FakeResponse":
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def read(self) -> bytes:
            return b'{"version":"test-version"}'

    def fake_urlopen(request: object, timeout: float) -> FakeResponse:
        urls.append(request.full_url)  # type: ignore[attr-defined]
        assert timeout == 3.0
        return FakeResponse()

    monkeypatch.setattr(  # type: ignore[attr-defined]
        "zyrial_knowledge.store.urllib.request.urlopen",
        fake_urlopen,
    )

    result = embedder.probe(1024)

    assert urls == ["http://127.0.0.1:11434/api/version"]
    assert result == {
        "model": "test-model",
        "dimensions": 1024,
        "reachable": True,
        "probe": "api-version",
        "version": "test-version",
    }

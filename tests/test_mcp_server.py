from pathlib import Path
from typing import Any, Dict, List, Sequence

from zyrial_knowledge.models import Document
from zyrial_knowledge.store import KnowledgeStore
import zyrial_knowledge.mcp_server as mcp_server


class NoHealthEmbeddings:
    health_calls = 0

    def __init__(self, _base_url: str, _model: str, _timeout: int) -> None:
        pass

    def health(self) -> Dict[str, Any]:
        type(self).health_calls += 1
        raise AssertionError("stats must not call the embedding backend")

    def embed_query(self, _value: str) -> List[float]:
        raise AssertionError("stats must not call the embedding backend")


class FakeEmbeddings:
    def embed_documents(self, values: Sequence[str]) -> List[List[float]]:
        return [[1.0, 0.0, 0.0, 0.0] for _value in values]


def test_mcp_stats_does_not_wait_for_embedding_backend(
    tmp_path: Path,
    monkeypatch: object,
) -> None:
    database = tmp_path / "knowledge.db"
    writer = KnowledgeStore(database, 4)
    try:
        writer.upsert(
            Document(
                source_type="document",
                source_uri="/tmp/mcp.md",
                title="MCP",
                content="MCP read path",
            ),
            FakeEmbeddings(),
            3200,
            320,
            8,
        )
    finally:
        writer.close()

    config = {
        "database": str(database),
        "embedding_model": "unused",
        "ollama_url": "http://127.0.0.1:11434",
        "embedding_timeout": 600,
    }
    NoHealthEmbeddings.health_calls = 0
    monkeypatch.setattr(mcp_server, "load_config", lambda _path: config)  # type: ignore[attr-defined]
    monkeypatch.setattr(  # type: ignore[attr-defined]
        mcp_server,
        "OllamaEmbeddings",
        NoHealthEmbeddings,
    )

    response = mcp_server._call_tool("knowledge_stats", {})

    assert response["isError"] is False
    assert response["structuredContent"]["result"]["documents"] == 1
    assert NoHealthEmbeddings.health_calls == 0


def test_mcp_fulltext_search_does_not_call_embedding_backend(
    tmp_path: Path,
    monkeypatch: object,
) -> None:
    database = tmp_path / "knowledge.db"
    writer = KnowledgeStore(database, 4)
    try:
        writer.upsert(
            Document(
                source_type="session_hermes",
                source_uri="hermes://session/1",
                title="Hermes Projektkontext",
                content="Hermes findet Projektkontext ohne laufende Ollama-Inferenz.",
                project="Hermes",
                session_id="session-1",
                metadata={"channel": "test"},
            ),
            FakeEmbeddings(),
            3200,
            320,
            8,
        )
    finally:
        writer.close()

    config = {
        "database": str(database),
        "embedding_model": "unused",
        "ollama_url": "http://127.0.0.1:11434",
        "embedding_timeout": 600,
    }
    monkeypatch.setattr(mcp_server, "load_config", lambda _path: config)  # type: ignore[attr-defined]
    monkeypatch.setattr(  # type: ignore[attr-defined]
        mcp_server,
        "OllamaEmbeddings",
        NoHealthEmbeddings,
    )

    response = mcp_server._call_tool(
        "knowledge_search",
        {
            "query": "Hermes Projektkontext",
            "limit": 3,
            "source_type": "session_hermes",
            "search_mode": "fulltext",
        },
    )

    assert response["isError"] is False
    results = response["structuredContent"]["result"]
    assert len(results) == 1
    assert results[0]["source_uri"] == "hermes://session/1"
    assert results[0]["project"] == "Hermes"
    assert results[0]["metadata"] == {"channel": "test"}


def test_mcp_default_search_does_not_call_embedding_backend(
    tmp_path: Path,
    monkeypatch: object,
) -> None:
    database = tmp_path / "knowledge.db"
    writer = KnowledgeStore(database, 4)
    try:
        writer.upsert(
            Document(
                source_type="session_codex",
                source_uri="codex://session/1",
                title="Codex Projektkontext",
                content="Codex findet Projektkontext per Volltextsuche.",
            ),
            FakeEmbeddings(),
            3200,
            320,
            8,
        )
    finally:
        writer.close()

    config = {
        "database": str(database),
        "embedding_model": "unused",
        "ollama_url": "disabled://local-ai-removed",
        "embedding_timeout": 600,
    }
    monkeypatch.setattr(mcp_server, "load_config", lambda _path: config)  # type: ignore[attr-defined]
    monkeypatch.setattr(  # type: ignore[attr-defined]
        mcp_server,
        "OllamaEmbeddings",
        NoHealthEmbeddings,
    )

    response = mcp_server._call_tool(
        "knowledge_search",
        {"query": "Codex Projektkontext", "limit": 3},
    )

    assert response["isError"] is False
    results = response["structuredContent"]["result"]
    assert len(results) == 1
    assert results[0]["source_uri"] == "codex://session/1"


def test_mcp_search_schema_exposes_backward_compatible_modes() -> None:
    search_tool = next(
        tool for tool in mcp_server.TOOLS
        if tool["name"] == "knowledge_search"
    )
    search_mode = search_tool["inputSchema"]["properties"]["search_mode"]

    assert search_mode == {
        "type": "string",
        "enum": ["hybrid", "fulltext"],
        "default": "fulltext",
    }

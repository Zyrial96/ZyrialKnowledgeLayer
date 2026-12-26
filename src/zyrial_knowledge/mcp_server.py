import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

from . import __version__
from .config import DEFAULT_CONFIG_PATH, load_config
from .store import KnowledgeStore, OllamaEmbeddings
from .verify import verify


TOOLS: List[Dict[str, Any]] = [
    {
        "name": "knowledge_search",
        "description": (
            "Hybrid semantic/full-text or Ollama-independent full-text search "
            "across local notes, documents, and AI sessions."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 30, "default": 8},
                "source_type": {"type": "string", "default": ""},
                "search_mode": {
                    "type": "string",
                    "enum": ["hybrid", "fulltext"],
                    "default": "fulltext",
                },
            },
            "required": ["query"],
            "additionalProperties": False,
        },
    },
    {
        "name": "knowledge_stats",
        "description": "Show indexed coverage, source counts, redactions, and last update time.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "knowledge_health",
        "description": "Verify local embeddings, SQLite integrity, and vector/full-text completeness.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "knowledge_verify",
        "description": (
            "Run the full source-coverage, freshness, secret, integrity, and "
            "real-retrieval acceptance audit. This is slower than knowledge_health."
        ),
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
]

SUPPORTED_PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")


def _resources() -> Tuple[Dict[str, Any], OllamaEmbeddings, KnowledgeStore]:
    config = load_config(DEFAULT_CONFIG_PATH)
    database = Path(str(config["database"]))
    embedder = OllamaEmbeddings(
        str(config.get("ollama_url", "http://127.0.0.1:11434")),
        str(config["embedding_model"]),
        int(config.get("embedding_timeout", 600)),
    )
    dimensions = KnowledgeStore.stored_dimensions(database)
    if (dimensions == 0) != (config.get("index_mode") == "fulltext"):
        raise ValueError("Profile type does not match the index.")
    store = KnowledgeStore(database, dimensions, read_only=True)
    return config, embedder, store


def _call_tool(name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
    _config, embedder, store = _resources()
    try:
        if name == "knowledge_search":
            query = str(arguments.get("query") or "").strip()
            if not query:
                raise ValueError("query must not be empty")
            limit = max(1, min(int(arguments.get("limit", 8)), 30))
            source_type = str(arguments.get("source_type") or "")
            search_mode = str(arguments.get("search_mode") or "fulltext")
            if _config.get("index_mode") == "fulltext":
                from .profile import search
                if search_mode != "fulltext":
                    raise ValueError("Only fulltext search is enabled")
                result = search(store, _config, query, limit, source_type)
            elif search_mode == "fulltext":
                result: Any = store.search_fulltext(
                    query,
                    limit,
                    source_type,
                )
            elif search_mode == "hybrid":
                result = store.search(
                    query,
                    embedder.embed_query(query),
                    limit,
                    source_type,
                )
            else:
                raise ValueError(
                    "search_mode must be 'hybrid' or 'fulltext'"
                )
        elif _config.get("index_mode") == "fulltext" and name in {
            "knowledge_stats", "knowledge_health", "knowledge_verify"
        }:
            from .profile import status
            result = status(store, _config)
        elif name == "knowledge_stats":
            result = store.stats()
        elif name == "knowledge_health":
            integrity = store.health_integrity()
            secret_audit = store.secret_audit(max_chunks=1000)
            result = {
                "embedding": embedder.probe(store.dimensions),
                "store": store.stats(),
                "integrity": integrity,
                "secret_audit": secret_audit,
                "ok": integrity["ok"] and secret_audit["ok"],
            }
        elif name == "knowledge_verify":
            audit = verify(_config)
            return {
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps(audit, ensure_ascii=False, indent=2),
                    }
                ],
                "structuredContent": {"result": audit},
                "isError": False,
            }
        else:
            raise ValueError("Unknown tool: %s" % name)
        return {
            "content": [
                {"type": "text", "text": json.dumps(result, ensure_ascii=False, indent=2)}
            ],
            "structuredContent": {"result": result},
            "isError": False,
        }
    finally:
        store.close()


def _response(request_id: Any, result: Any) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _error(request_id: Any, code: int, message: str) -> Dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": code, "message": message},
    }


def handle(request: Dict[str, Any]) -> Dict[str, Any]:
    request_id = request.get("id")
    method = request.get("method")
    if method == "initialize":
        params = request.get("params") or {}
        requested_version = str(params.get("protocolVersion") or "")
        protocol_version = (
            requested_version
            if requested_version in SUPPORTED_PROTOCOL_VERSIONS
            else SUPPORTED_PROTOCOL_VERSIONS[0]
        )
        return _response(
            request_id,
            {
                "protocolVersion": protocol_version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "zyrial-knowledge", "version": __version__},
            },
        )
    if method == "ping":
        return _response(request_id, {})
    if method == "tools/list":
        return _response(request_id, {"tools": TOOLS})
    if method == "tools/call":
        params = request.get("params") or {}
        try:
            result = _call_tool(str(params.get("name") or ""), params.get("arguments") or {})
            return _response(request_id, result)
        except Exception as error:
            return _response(
                request_id,
                {
                    "content": [{"type": "text", "text": "Knowledge request failed (%s)" % type(error).__name__}],
                    "isError": True,
                },
            )
    return _error(request_id, -32601, "Method not found")


def main() -> None:
    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            request = json.loads(line)
            if request.get("method", "").startswith("notifications/"):
                continue
            response = handle(request)
        except Exception as error:
            response = _error(None, -32700, "Invalid request")
        sys.stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()

"""Deterministic, redaction-preserving Life Graph export.

The SQLite knowledge index is the sole source of truth.  This module never reads
the original document or session URI.  It exports only structured provenance and
a bounded excerpt from the already-redacted ``chunks.content`` column.
"""

import hashlib
import json
import os
import re
import sqlite3
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Counter as CounterType, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import quote

from .redact import redact_secrets


BUILDER = "zyrial-knowledge deterministic-life-graph-v1"
TOKEN = re.compile(r"[^\W\d_][\wÄÖÜäöüß-]{3,}", re.UNICODE)
REDACTED_TOKEN = re.compile(r"^redacted(?:_|-)?", re.IGNORECASE)
STOP_WORDS = {
    "aber", "alle", "alles", "also", "auch", "auf", "aus", "bei", "beim",
    "bereits", "bis", "dann", "das", "dass", "dem", "den", "der", "des",
    "die", "dies", "diese", "diesem", "diesen", "dieser", "doch", "durch",
    "eine", "einem", "einen", "einer", "eines", "fuer", "für", "gibt", "hat",
    "haben", "hier", "ich", "ihm", "ihn", "ihre", "ihren", "ist", "kann",
    "kein", "keine", "man", "mehr", "mein", "meine", "mit", "muss", "nach",
    "nicht", "noch", "oder", "sich", "sind", "soll", "ueber", "über", "und",
    "unter", "vom", "von", "war", "werden", "wie", "wird", "wir", "wurde",
    "zum", "zur", "the", "and", "are", "but", "for", "from", "have", "into",
    "not", "that", "this", "was", "were", "will", "with", "you", "your",
    "http", "https", "www", "com", "chunk", "session", "document",
}


def _hash(*parts: str) -> str:
    value = "\0".join(parts).encode("utf-8", errors="strict")
    return hashlib.sha256(value).hexdigest()


def _identifier(kind: str, *parts: str) -> str:
    return "life_%s_%s" % (kind, _hash(kind, *parts)[:24])


def _knowledge_uri(kind: str, value: str = "") -> str:
    suffix = "/" + quote(value, safe="") if value else ""
    return "knowledge://life-graph/%s%s" % (kind, suffix)


def _excerpt(value: str, limit: int) -> str:
    compact = re.sub(r"\s+", " ", value).strip()
    if len(compact) <= limit:
        return compact
    if limit <= 1:
        return compact[:limit]
    return compact[: limit - 1].rstrip() + "…"


def _period(timestamp: Optional[float]) -> Tuple[str, str]:
    if timestamp is None:
        return "undated", "Ohne Datum"
    try:
        value = datetime.fromtimestamp(float(timestamp), tz=timezone.utc)
    except (ValueError, OverflowError, OSError, TypeError):
        return "undated", "Ohne Datum"
    return value.strftime("%Y-%m"), value.strftime("%Y-%m")


def _topic_terms(value: str) -> Iterable[str]:
    for match in TOKEN.finditer(value.casefold()):
        term = match.group(0).strip("-")
        if term and term not in STOP_WORDS and not REDACTED_TOKEN.match(term):
            yield term


def _node(
    node_id: str,
    label: str,
    node_type: str,
    source_file: str,
    community: int,
    **provenance: Any
) -> Dict[str, Any]:
    value: Dict[str, Any] = {
        "id": node_id,
        "label": label,
        "norm_label": label.casefold(),
        "file_type": node_type,
        "node_type": node_type,
        "source_file": source_file,
        "source_location": provenance.pop("source_location", None),
        "community": community,
    }
    value.update(provenance)
    return value


def _edge(
    source: str,
    target: str,
    relation: str,
    source_file: str,
    source_location: Optional[str] = None,
) -> Dict[str, Any]:
    return {
        "source": source,
        "target": target,
        "relation": relation,
        "confidence": "EXTRACTED",
        "confidence_score": 1.0,
        "source_file": source_file,
        "source_location": source_location,
        "weight": 1,
    }


def _canonical_hash(value: Any) -> str:
    encoded = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _text_values(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _text_values(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _text_values(item)


def validate_life_graph(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Validate structural integrity and prove that no live secret escaped."""
    if payload.get("directed") is not True:
        raise ValueError("Life Graph must be directed")
    nodes = payload.get("nodes")
    links = payload.get("links")
    if not isinstance(nodes, list) or not isinstance(links, list):
        raise ValueError("Life Graph requires nodes and links lists")

    ids = [str(node.get("id", "")) for node in nodes]
    if not all(ids) or len(ids) != len(set(ids)):
        raise ValueError("Life Graph contains missing or duplicate node IDs")
    id_set = set(ids)
    dangling = 0
    self_loops = 0
    edge_keys: Set[Tuple[str, str, str]] = set()
    for link in links:
        source = str(link.get("source", ""))
        target = str(link.get("target", ""))
        relation = str(link.get("relation", ""))
        if source not in id_set or target not in id_set:
            dangling += 1
        if source == target:
            self_loops += 1
        key = (source, target, relation)
        if key in edge_keys:
            raise ValueError("Life Graph contains duplicate edges")
        edge_keys.add(key)
    if dangling:
        raise ValueError("Life Graph contains %d dangling edge endpoints" % dangling)
    if self_loops:
        raise ValueError("Life Graph contains %d self-loops" % self_loops)

    for item in list(nodes) + list(links):
        source_file = item.get("source_file")
        if not isinstance(source_file, str) or not source_file.startswith("knowledge://"):
            raise ValueError("Every Life Graph node and edge needs knowledge:// provenance")
    forbidden_fields = {"content", "raw_content", "raw_text", "body", "text"}
    for node in nodes:
        if forbidden_fields.intersection(node):
            raise ValueError("Life Graph nodes may not contain raw content fields")

    secret_findings = 0
    for value in _text_values(payload):
        _redacted, count = redact_secrets(value)
        secret_findings += count
        if secret_findings:
            break
    if secret_findings:
        raise ValueError("Life Graph secret scan failed")

    node_counts = dict(sorted(Counter(str(node["node_type"]) for node in nodes).items()))
    relation_counts = dict(sorted(Counter(str(link["relation"]) for link in links).items()))
    graph_hash = _canonical_hash({"nodes": nodes, "links": links})
    expected_hash = payload.get("graph", {}).get("graph_content_hash")
    if expected_hash and expected_hash != graph_hash:
        raise ValueError("Life Graph content hash does not match its snapshot")
    return {
        "ok": True,
        "nodes": len(nodes),
        "links": len(links),
        "node_counts": node_counts,
        "relation_counts": relation_counts,
        "unique_ids": True,
        "dangling_endpoint_edges": 0,
        "self_loop_edges": 0,
        "secret_findings": 0,
        "graph_content_hash": graph_hash,
    }


def _open_read_only(database: Path) -> sqlite3.Connection:
    uri = "file:%s?mode=ro" % quote(str(database.resolve()), safe="/")
    connection = sqlite3.connect(uri, uri=True, timeout=60)
    connection.row_factory = sqlite3.Row
    return connection


def _check_database(connection: sqlite3.Connection) -> None:
    integrity = connection.execute("PRAGMA quick_check").fetchone()[0]
    if integrity != "ok":
        raise ValueError("Knowledge database integrity check failed: %s" % integrity)
    required = {
        "documents": {
            "id", "source_type", "source_uri", "title", "project", "session_id",
            "created_at", "modified_at", "content_hash", "redactions", "indexed_at",
        },
        "chunks": {
            "id", "document_id", "chunk_index", "content", "content_hash",
        },
    }
    for table, columns in required.items():
        present = {str(row[1]) for row in connection.execute("PRAGMA table_info(%s)" % table)}
        missing = sorted(columns - present)
        if missing:
            raise ValueError("Knowledge database %s table lacks: %s" % (table, ", ".join(missing)))
    orphaned = connection.execute(
        "SELECT COUNT(*) FROM chunks c LEFT JOIN documents d ON d.id=c.document_id "
        "WHERE d.id IS NULL"
    ).fetchone()[0]
    if orphaned:
        raise ValueError("Knowledge database contains orphaned chunks")


def _atomic_write(path: Path, payload: Dict[str, Any]) -> str:
    data = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    temporary = ""
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", dir=str(path.parent), prefix=".graph.json.", delete=False
        ) as handle:
            temporary = handle.name
            os.chmod(temporary, 0o600)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, str(path))
        os.chmod(str(path), 0o600)
        directory_fd = os.open(str(path.parent), os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if temporary and os.path.exists(temporary):
            os.unlink(temporary)
    return hashlib.sha256(data).hexdigest()


def build_life_graph(config: Dict[str, Any]) -> Dict[str, Any]:
    """Build and atomically replace a Graphify-compatible personal Life Graph."""
    if not config.get("database"):
        raise ValueError("Missing configuration key: database")
    if not config.get("life_graph_directory"):
        raise ValueError("Missing configuration key: life_graph_directory")
    database = Path(str(config["database"])).expanduser()
    if not database.is_file():
        raise FileNotFoundError(str(database))

    root_directory = Path(str(config["life_graph_directory"])).expanduser()
    output_directory = root_directory / "graphify-out"
    root_directory.mkdir(parents=True, exist_ok=True)
    output_directory.mkdir(parents=True, exist_ok=True)
    os.chmod(str(root_directory), 0o700)
    os.chmod(str(output_directory), 0o700)
    graph_path = output_directory / "graph.json"

    excerpt_chars = max(40, min(int(config.get("life_graph_excerpt_chars", 240)), 1000))
    topics_per_document = max(
        0, min(int(config.get("life_graph_topics_per_document", 3)), 12)
    )
    max_topics = max(0, min(int(config.get("life_graph_max_topics", 256)), 2048))
    include_evidence_nodes = bool(
        config.get("life_graph_include_evidence_nodes", True)
    )

    connection = _open_read_only(database)
    try:
        connection.execute("BEGIN")
        _check_database(connection)
        document_rows = connection.execute(
            "SELECT id, source_type, source_uri, title, project, session_id, "
            "created_at, modified_at, content_hash, redactions, indexed_at "
            "FROM documents ORDER BY id"
        ).fetchall()
        source_types = sorted({str(row["source_type"]) for row in document_rows})
        communities = {source_type: index + 1 for index, source_type in enumerate(source_types)}

        nodes: List[Dict[str, Any]] = []
        links: List[Dict[str, Any]] = []
        node_ids: Set[str] = set()
        edge_keys: Set[Tuple[str, str, str]] = set()
        source_counts: CounterType[str] = Counter()
        topic_candidates: Dict[str, CounterType[str]] = defaultdict(Counter)
        topic_document_frequency: CounterType[str] = Counter()
        snapshot_hasher = hashlib.sha256()

        def add_node(value: Dict[str, Any]) -> None:
            if value["id"] not in node_ids:
                node_ids.add(value["id"])
                nodes.append(value)

        def add_edge(value: Dict[str, Any]) -> None:
            key = (value["source"], value["target"], value["relation"])
            if value["source"] != value["target"] and key not in edge_keys:
                edge_keys.add(key)
                links.append(value)

        root_id = _identifier("root", "personal-life-graph")
        add_node(_node(root_id, "Persönlicher Life Graph", "root", _knowledge_uri("root"), 0))

        source_nodes: Dict[str, str] = {}
        project_nodes: Dict[Tuple[str, str], str] = {}
        session_nodes: Dict[Tuple[str, str, str], str] = {}
        period_nodes: Dict[str, str] = {}
        document_nodes: Dict[str, str] = {}
        document_source_files: Dict[str, str] = {}
        document_communities: Dict[str, int] = {}
        document_provenance: Dict[str, Dict[str, Any]] = {}

        for row in document_rows:
            doc_id = str(row["id"])
            source_type = str(row["source_type"])
            source_uri = str(row["source_uri"])
            title = str(row["title"])
            project = str(row["project"] or "")
            session_id = str(row["session_id"] or "")
            community = communities[source_type]
            source_counts[source_type] += 1
            source_file = _knowledge_uri("document", doc_id)
            document_source_files[doc_id] = source_file
            document_communities[doc_id] = community
            document_provenance[doc_id] = {
                "source_type": source_type,
                "source_uri": source_uri,
                "project": project,
                "session_id": session_id,
                "created_at": row["created_at"],
                "modified_at": row["modified_at"],
                "indexed_at": row["indexed_at"],
            }
            snapshot_hasher.update(
                json.dumps(
                    [
                        "document", doc_id, source_type, source_uri, title, project,
                        session_id, row["created_at"], row["modified_at"],
                        str(row["content_hash"]), int(row["redactions"] or 0),
                        row["indexed_at"],
                    ],
                    ensure_ascii=False,
                    separators=(",", ":"),
                ).encode("utf-8")
            )

            source_node = source_nodes.get(source_type)
            if source_node is None:
                source_node = _identifier("source", source_type)
                source_nodes[source_type] = source_node
                add_node(
                    _node(
                        source_node, source_type, "source_type",
                        _knowledge_uri("source-type", source_type), community,
                        source_type=source_type,
                    )
                )
                add_edge(_edge(root_id, source_node, "contains_source_type", _knowledge_uri("root")))

            parent_id = source_node
            if project:
                project_key = (source_type, project)
                project_node = project_nodes.get(project_key)
                if project_node is None:
                    project_node = _identifier("project", source_type, project)
                    project_nodes[project_key] = project_node
                    add_node(
                        _node(
                            project_node, project, "project",
                            _knowledge_uri("project", "%s/%s" % project_key), community,
                            source_type=source_type, project=project,
                        )
                    )
                    add_edge(_edge(source_node, project_node, "contains_project", _knowledge_uri("source-type", source_type)))
                parent_id = project_node
            if session_id:
                session_key = (source_type, project, session_id)
                session_node = session_nodes.get(session_key)
                if session_node is None:
                    session_node = _identifier("session", *session_key)
                    session_nodes[session_key] = session_node
                    add_node(
                        _node(
                            session_node, session_id, "session",
                            _knowledge_uri("session", "%s/%s/%s" % session_key), community,
                            source_type=source_type, project=project, session_id=session_id,
                        )
                    )
                    add_edge(_edge(parent_id, session_node, "contains_session", _knowledge_uri("session", "%s/%s/%s" % session_key)))
                parent_id = session_node

            graph_doc_id = _identifier("document", doc_id)
            document_nodes[doc_id] = graph_doc_id
            add_node(
                _node(
                    graph_doc_id, title, "document", source_file, community,
                    source_type=source_type, source_uri=source_uri, project=project,
                    session_id=session_id, document_id=doc_id,
                    content_hash=str(row["content_hash"]),
                    redactions=int(row["redactions"] or 0),
                    created_at=row["created_at"], modified_at=row["modified_at"],
                    indexed_at=row["indexed_at"],
                )
            )
            add_edge(_edge(parent_id, graph_doc_id, "contains_document", source_file))

            period_key, period_label = _period(
                row["created_at"] if row["created_at"] is not None
                else row["modified_at"] if row["modified_at"] is not None
                else row["indexed_at"]
            )
            period_node = period_nodes.get(period_key)
            if period_node is None:
                period_node = _identifier("period", period_key)
                period_nodes[period_key] = period_node
                add_node(
                    _node(
                        period_node, period_label, "period",
                        _knowledge_uri("period", period_key), 0, period=period_key,
                    )
                )
                add_edge(_edge(root_id, period_node, "contains_period", _knowledge_uri("root")))
            add_edge(_edge(graph_doc_id, period_node, "active_in", source_file))
            topic_candidates[doc_id].update({term: 3 for term in _topic_terms(title)})

        chunk_count = 0
        chunk_cursor = connection.execute(
            "SELECT id, document_id, chunk_index, content, content_hash "
            "FROM chunks ORDER BY document_id, chunk_index, id"
        )
        for row in chunk_cursor:
            doc_id = str(row["document_id"])
            if doc_id not in document_nodes:
                raise ValueError("Knowledge database contains a chunk without an exported document")
            chunk_count += 1
            chunk_index = int(row["chunk_index"])
            content = str(row["content"])
            content_hash = str(row["content_hash"])
            _verified_content, live_secret_count = redact_secrets(content)
            if live_secret_count:
                raise ValueError(
                    "Knowledge database contains an unredacted secret in a chunk"
                )
            source_file = document_source_files[doc_id]
            snapshot_hasher.update(
                json.dumps(
                    ["chunk", doc_id, chunk_index, content_hash],
                    ensure_ascii=False,
                    separators=(",", ":"),
                ).encode("utf-8")
            )
            if include_evidence_nodes:
                evidence_id = _identifier(
                    "evidence",
                    doc_id,
                    str(chunk_index),
                    content_hash,
                )
                label = _excerpt(content, excerpt_chars) or "Leerer redigierter Ausschnitt"
                # Excerpt boundaries can turn a harmless phrase into something that
                # resembles a key/value secret (for example by joining whitespace or
                # truncating nearby context). Re-run the redactor on the bounded
                # presentation string while still failing above on live DB secrets.
                label, _excerpt_redactions = redact_secrets(label)
                add_node(
                    _node(
                        evidence_id,
                        label,
                        "evidence_chunk",
                        source_file,
                        document_communities[doc_id],
                        source_location="chunk:%d" % chunk_index,
                        document_id=doc_id,
                        chunk_index=chunk_index,
                        content_hash=content_hash,
                        **document_provenance[doc_id]
                    )
                )
                add_edge(
                    _edge(
                        document_nodes[doc_id],
                        evidence_id,
                        "has_evidence",
                        source_file,
                        "chunk:%d" % chunk_index,
                    )
                )
            topic_candidates[doc_id].update(_topic_terms(content))

        for counter in topic_candidates.values():
            topic_document_frequency.update(counter.keys())
        selected_topics = {
            term
            for term, _count in sorted(
                topic_document_frequency.items(), key=lambda item: (-item[1], item[0])
            )[:max_topics]
        }
        topic_nodes: Dict[str, str] = {}
        for doc_id in sorted(topic_candidates):
            if topics_per_document == 0:
                break
            ranked = sorted(
                (
                    (term, score, topic_document_frequency[term])
                    for term, score in topic_candidates[doc_id].items()
                    if term in selected_topics
                ),
                key=lambda item: (-item[1], -item[2], item[0]),
            )[:topics_per_document]
            for term, _score, frequency in ranked:
                topic_node = topic_nodes.get(term)
                if topic_node is None:
                    topic_node = _identifier("topic", term)
                    topic_nodes[term] = topic_node
                    add_node(
                        _node(
                            topic_node, term, "topic", _knowledge_uri("topic", term), 0,
                            topic=term, document_frequency=frequency,
                        )
                    )
                    add_edge(_edge(root_id, topic_node, "contains_topic", _knowledge_uri("root")))
                add_edge(
                    _edge(
                        document_nodes[doc_id], topic_node, "about",
                        document_source_files[doc_id],
                    )
                )

        nodes.sort(key=lambda item: str(item["id"]))
        links.sort(
            key=lambda item: (
                str(item["source"]), str(item["target"]), str(item["relation"])
            )
        )
        source_snapshot_hash = snapshot_hasher.hexdigest()
        graph_content_hash = _canonical_hash({"nodes": nodes, "links": links})
        latest_indexed_at = max(
            (float(row["indexed_at"]) for row in document_rows), default=0.0
        )
        snapshot = {
            "documents": len(document_rows),
            "chunks": chunk_count,
            "source_counts": dict(sorted(source_counts.items())),
            "source_snapshot_hash": source_snapshot_hash,
        }
        payload: Dict[str, Any] = {
            "directed": True,
            "multigraph": False,
            "graph": {
                "hyperedges": [],
                "builder": BUILDER,
                "source_root": "knowledge://local-index",
                "generated_at": latest_indexed_at,
                "include_evidence_nodes": include_evidence_nodes,
                "snapshot": snapshot,
                "graph_content_hash": graph_content_hash,
            },
            "nodes": nodes,
            "links": links,
            "hyperedges": [],
        }
        validation = validate_life_graph(payload)
    finally:
        connection.close()

    previous_nodes: Set[str] = set()
    previous_links: Set[Tuple[str, str, str]] = set()
    if graph_path.exists():
        try:
            previous = json.loads(graph_path.read_text(encoding="utf-8"))
            previous_nodes = {str(node["id"]) for node in previous.get("nodes", [])}
            previous_links = {
                (str(link["source"]), str(link["target"]), str(link["relation"]))
                for link in previous.get("links", [])
            }
        except (OSError, ValueError, KeyError, TypeError):
            previous_nodes = set()
            previous_links = set()

    file_sha256 = _atomic_write(graph_path, payload)
    current_nodes = {str(node["id"]) for node in payload["nodes"]}
    current_links = {
        (str(link["source"]), str(link["target"]), str(link["relation"]))
        for link in payload["links"]
    }
    return {
        "ok": True,
        "graph": str(graph_path),
        "database": str(database),
        "documents": len(document_rows),
        "chunks": snapshot["chunks"],
        "nodes": validation["nodes"],
        "links": validation["links"],
        "node_counts": validation["node_counts"],
        "relation_counts": validation["relation_counts"],
        "source_counts": snapshot["source_counts"],
        "include_evidence_nodes": include_evidence_nodes,
        "source_snapshot_hash": source_snapshot_hash,
        "graph_content_hash": graph_content_hash,
        "file_sha256": file_sha256,
        "stale_nodes_removed": len(previous_nodes - current_nodes),
        "stale_links_removed": len(previous_links - current_links),
        "validation": validation,
    }

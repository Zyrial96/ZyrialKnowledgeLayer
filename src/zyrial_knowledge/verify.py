import hashlib
import json
import os
import re
import subprocess
import time
from collections import Counter
from copy import deepcopy
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from .apple_calendar_source import iter_apple_calendar
from .apple_contacts_source import iter_apple_contacts
from .apple_notes_source import iter_apple_notes
from .extractors import (
    OCR_EXCLUDED_PACKAGE_SUFFIXES,
    OCR_IMAGE_EXTENSIONS,
    _extract_image_ocr,
    extract_file,
    iter_supported_paths,
)
from .indexer import iter_sources
from .life_graph import validate_life_graph
from .store import KnowledgeStore, OllamaEmbeddings


EXTERNAL_SOURCE_SPECS = (
    ("email", ("remote_maildir",), "email"),
    ("apple_messages", ("apple_messages",), "apple-messages"),
    ("apple_mail", ("apple_mail",), "apple-mail"),
    ("apple_notes", ("apple_notes",), "apple-notes"),
    ("apple_contacts", ("apple_contacts",), "apple-contacts"),
    ("apple_calendar", ("apple_calendar",), "apple-calendar"),
    (
        "browser_history",
        ("chrome_history", "apple_safari_history"),
        "browser-history",
    ),
    ("paperless", ("paperless",), "paperless"),
    ("homeassistant", ("homeassistant",), "homeassistant"),
    ("unraid_inventory", ("unraid",), "unraid"),
)

DIAGNOSTIC_SOURCE_ITERATORS = {
    "apple_notes": iter_apple_notes,
    "apple_contacts": iter_apple_contacts,
    "apple_calendar": iter_apple_calendar,
}
SAFE_DIAGNOSTIC_CODE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
EMAIL_ATTACHMENT_MARKER = "/attachments/"
EMAIL_PART_SUFFIX = re.compile(r"/parts/\d+$")


def _email_uri_sets(values: Iterable[str]) -> Tuple[Set[str], Set[str]]:
    messages: Set[str] = set()
    attachments: Set[str] = set()
    for value in values:
        if EMAIL_ATTACHMENT_MARKER in value:
            attachments.add(EMAIL_PART_SUFFIX.sub("", value))
        else:
            messages.add(value)
    return messages, attachments


def _onenote_audit(config: Dict[str, Any]) -> Dict[str, Any]:
    settings = config.get("onenote_verification") or {}
    if not settings.get("enabled", False):
        return {"enabled": False, "ok": True}
    python_path = Path(str(settings.get("python", ""))).expanduser()
    script_path = Path(str(settings.get("script", ""))).expanduser()
    report_path = Path(str(settings.get("report", ""))).expanduser()
    result: Dict[str, Any] = {
        "enabled": True,
        "ok": False,
        "status": "error",
        "violations": None,
        "observed": {},
        "archive_verification": None,
        "private_report": False,
    }
    if not python_path.is_file() or not script_path.is_file() or not report_path.parent:
        result["error"] = "OneNote verifier paths are missing"
        return result
    try:
        command = [str(python_path), str(script_path), "--report", str(report_path)]
        wrapped_key = str(settings.get("wrapped_key", "")).strip()
        identity = str(settings.get("identity", "")).strip()
        if bool(wrapped_key) != bool(identity):
            result["error"] = "OneNote archive key settings are incomplete"
            return result
        if wrapped_key:
            command.extend(["--wrapped-key", wrapped_key, "--identity", identity])
        process = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=int(settings.get("timeout_seconds", 900)),
        )
        payload = _json_object(report_path)
        report_mode = os.stat(str(report_path)).st_mode & 0o777
        result["private_report"] = report_mode == 0o600
        result["status"] = str(payload.get("status", "error"))
        violations = payload.get("violations")
        result["violations"] = len(violations) if isinstance(violations, list) else None
        observed = payload.get("observed")
        if isinstance(observed, dict):
            allowed = {
                "sources",
                "revisions",
                "fingerprints",
                "notes",
                "resource_files",
                "secure_archives",
                "authenticated_archives",
            }
            result["observed"] = {
                key: observed[key] for key in sorted(allowed.intersection(observed))
            }
        result["archive_verification"] = payload.get("archive_validation")
        result["returncode"] = process.returncode
        archive_authenticated = bool(
            isinstance(result["archive_verification"], dict)
            and result["archive_verification"].get("authenticated_payloads") is True
        )
        authentication_ok = (
            archive_authenticated
            if settings.get("require_authenticated_archives", False)
            else True
        )
        result["ok"] = (
            process.returncode == 0
            and result["status"] == "ok"
            and result["violations"] == 0
            and result["private_report"]
            and authentication_ok
        )
    except (OSError, ValueError, TypeError, json.JSONDecodeError, subprocess.TimeoutExpired) as error:
        result["error"] = "OneNote verifier failed: %s" % type(error).__name__
    return result


def _life_graph_source_snapshot(store: KnowledgeStore) -> Dict[str, Any]:
    """Reproduce the deterministic Life Graph database snapshot."""
    snapshot_hasher = hashlib.sha256()
    source_counts: Counter = Counter()
    document_rows = store.connection.execute(
        "SELECT id, source_type, source_uri, title, project, session_id, "
        "created_at, modified_at, content_hash, redactions, indexed_at "
        "FROM documents ORDER BY id"
    ).fetchall()
    for row in document_rows:
        source_type = str(row[1])
        source_counts[source_type] += 1
        snapshot_hasher.update(
            json.dumps(
                [
                    "document",
                    str(row[0]),
                    source_type,
                    str(row[2]),
                    str(row[3]),
                    str(row[4] or ""),
                    str(row[5] or ""),
                    row[6],
                    row[7],
                    str(row[8]),
                    int(row[9] or 0),
                    row[10],
                ],
                ensure_ascii=False,
                separators=(",", ":"),
            ).encode("utf-8")
        )

    chunk_count = 0
    chunk_rows = store.connection.execute(
        "SELECT id, document_id, chunk_index, content, content_hash "
        "FROM chunks ORDER BY document_id, chunk_index, id"
    )
    for row in chunk_rows:
        chunk_count += 1
        snapshot_hasher.update(
            json.dumps(
                ["chunk", str(row[1]), int(row[2]), str(row[4])],
                ensure_ascii=False,
                separators=(",", ":"),
            ).encode("utf-8")
        )
    return {
        "documents": len(document_rows),
        "chunks": chunk_count,
        "source_counts": dict(sorted(source_counts.items())),
        "source_snapshot_hash": snapshot_hasher.hexdigest(),
        "latest_indexed_at": max(
            (float(row[10]) for row in document_rows), default=0.0
        ),
    }


def _json_object(path: Path) -> Dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        payload = json.load(handle)
    if not isinstance(payload, dict):
        raise ValueError("JSON root is not an object")
    return payload


def _global_paths(config: Dict[str, Any]) -> Tuple[Path, Path]:
    root = Path(
        str(config.get("graphify_global_directory", Path.home() / ".graphify"))
    ).expanduser()
    graph = Path(
        str(config.get("global_graph_path", root / "global-graph.json"))
    ).expanduser()
    manifest = Path(
        str(config.get("global_manifest_path", root / "global-manifest.json"))
    ).expanduser()
    return graph, manifest


def _alias_node_id(node: Dict[str, Any], alias: str) -> Optional[str]:
    if str(node.get("repo", "")) == alias and node.get("local_id") is not None:
        return str(node["local_id"])
    prefix = alias + "::"
    node_id = str(node.get("id", ""))
    if node_id.startswith(prefix):
        return node_id[len(prefix) :]
    return None


def _alias_endpoint(value: Any, alias: str) -> Optional[str]:
    prefix = alias + "::"
    endpoint = str(value or "")
    if endpoint.startswith(prefix):
        return endpoint[len(prefix) :]
    return None


def _edge_keys(
    links: Iterable[Dict[str, Any]], alias: Optional[str] = None
) -> set:
    keys = set()
    for link in links:
        if alias is None:
            source = str(link.get("source", ""))
            target = str(link.get("target", ""))
        else:
            source = _alias_endpoint(link.get("source"), alias)
            target = _alias_endpoint(link.get("target"), alias)
            if source is None or target is None:
                continue
        # Graphify's global registry is undirected and may reverse endpoints.
        endpoints = tuple(sorted((source, target)))
        keys.add((endpoints, str(link.get("relation", ""))))
    return keys


def _life_graph_audit(
    config: Dict[str, Any], store: KnowledgeStore
) -> Dict[str, Any]:
    """Strictly verify the private Life Graph and its global Graphify merge."""
    errors: List[str] = []
    root_value = config.get("life_graph_directory")
    graph_path = (
        Path(str(root_value)).expanduser() / "graphify-out" / "graph.json"
        if root_value
        else Path("")
    )
    result: Dict[str, Any] = {
        "ok": False,
        "graph": str(graph_path) if root_value else None,
        "exists": bool(root_value and graph_path.is_file()),
        "private_mode": False,
        "validation": None,
        "snapshot_current": False,
        "freshness_ok": False,
        "global_alias": str(config.get("life_graph_global_alias", "personal-life")),
        "global_manifest_ok": False,
        "global_graph_ok": False,
        "errors": errors,
    }
    if not root_value:
        errors.append("life_graph_directory is not configured")
        return result
    if not graph_path.is_file():
        errors.append("Life Graph file is missing")
        return result

    try:
        mode = os.stat(str(graph_path)).st_mode & 0o777
        result["mode"] = "0%o" % mode
        result["private_mode"] = mode == 0o600
        if not result["private_mode"]:
            errors.append("Life Graph file mode is not 0600")
    except OSError as error:
        errors.append("Life Graph stat failed: %s" % str(error)[:200])
        return result

    try:
        graph_bytes = graph_path.read_bytes()
        payload = json.loads(graph_bytes.decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("JSON root is not an object")
        validation = validate_life_graph(payload)
        result["validation"] = validation
        result["file_sha256"] = hashlib.sha256(graph_bytes).hexdigest()
    except (OSError, UnicodeError, ValueError, TypeError, json.JSONDecodeError) as error:
        errors.append("Life Graph validation failed: %s" % str(error)[:300])
        return result

    expected_snapshot = _life_graph_source_snapshot(store)
    actual_snapshot = payload.get("graph", {}).get("snapshot")
    result["expected_snapshot"] = expected_snapshot
    result["actual_snapshot"] = actual_snapshot
    result["snapshot_current"] = isinstance(actual_snapshot, dict) and all(
        actual_snapshot.get(key) == expected_snapshot[key]
        for key in ("documents", "chunks", "source_counts", "source_snapshot_hash")
    )
    if not result["snapshot_current"]:
        errors.append("Life Graph snapshot does not match the knowledge database")

    generated_at = payload.get("graph", {}).get("generated_at")
    generated_current = False
    try:
        generated_current = float(generated_at) == float(
            expected_snapshot["latest_indexed_at"]
        )
    except (TypeError, ValueError):
        generated_current = False
    max_age = int(
        config.get(
            "max_life_graph_age_seconds",
            config.get("max_index_age_seconds", 172800),
        )
    )
    file_age = max(0.0, time.time() - graph_path.stat().st_mtime)
    result["file_age_seconds"] = round(file_age, 3)
    result["generated_at_current"] = generated_current
    result["freshness_ok"] = generated_current and file_age <= max_age
    if not result["freshness_ok"]:
        errors.append("Life Graph is stale")

    alias = result["global_alias"]
    global_graph_path, manifest_path = _global_paths(config)
    result["global_graph"] = str(global_graph_path)
    result["global_manifest"] = str(manifest_path)
    try:
        manifest = _json_object(manifest_path)
        repos = manifest.get("repos")
        entry = repos.get(alias) if isinstance(repos, dict) else None
        if not isinstance(entry, dict):
            raise ValueError("stable alias %s is missing" % alias)
        manifest_checks = {
            "source_path": str(Path(str(entry.get("source_path", ""))).expanduser().resolve())
            == str(graph_path.resolve()),
            "node_count": "node_count" not in entry
            or int(entry["node_count"]) == int(validation["nodes"]),
            "edge_count": "edge_count" not in entry
            or int(entry["edge_count"]) == int(validation["links"]),
            "source_hash": "source_hash" not in entry
            or str(entry["source_hash"]) == result["file_sha256"][:16],
        }
        result["global_manifest_checks"] = manifest_checks
        result["global_manifest_entry"] = {
            key: entry.get(key)
            for key in ("source_path", "node_count", "edge_count", "source_hash")
        }
        result["global_manifest_ok"] = all(manifest_checks.values())
        if not result["global_manifest_ok"]:
            errors.append("Global Graphify manifest entry is stale or inconsistent")
    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError) as error:
        errors.append("Global Graphify manifest validation failed: %s" % str(error)[:300])
        entry = None

    try:
        global_graph = _json_object(global_graph_path)
        global_nodes = global_graph.get("nodes")
        global_links = global_graph.get("links")
        if not isinstance(global_nodes, list) or not isinstance(global_links, list):
            raise ValueError("global graph requires nodes and links lists")
        alias_nodes = {
            local_id
            for node in global_nodes
            for local_id in [_alias_node_id(node, alias)]
            if local_id is not None
        }
        expected_node_ids = {str(node["id"]) for node in payload["nodes"]}
        alias_edges = _edge_keys(global_links, alias)
        expected_edges = _edge_keys(payload["links"])
        global_checks = {
            "node_ids": alias_nodes == expected_node_ids,
            "edge_keys": alias_edges == expected_edges,
            "node_count": len(alias_nodes) == int(validation["nodes"]),
            "edge_count": len(alias_edges) == int(validation["links"]),
        }
        if isinstance(entry, dict):
            if "node_count" in entry:
                global_checks["manifest_node_count"] = len(alias_nodes) == int(
                    entry["node_count"]
                )
            if "edge_count" in entry:
                global_checks["manifest_edge_count"] = len(alias_edges) == int(
                    entry["edge_count"]
                )
        result["global_graph_checks"] = global_checks
        result["global_alias_nodes"] = len(alias_nodes)
        result["global_alias_links"] = len(alias_edges)
        result["global_graph_ok"] = all(global_checks.values())
        if not result["global_graph_ok"]:
            errors.append("Global Graphify graph does not contain the current Life Graph alias")
    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError) as error:
        errors.append("Global Graphify graph validation failed: %s" % str(error)[:300])

    result["ok"] = (
        result["exists"]
        and result["private_mode"]
        and bool(result["validation"] and result["validation"].get("ok"))
        and result["snapshot_current"]
        and result["freshness_ok"]
        and result["global_manifest_ok"]
        and result["global_graph_ok"]
        and not errors
    )
    return result


def _document_coverage(config: Dict[str, Any], store: KnowledgeStore) -> Dict[str, Any]:
    indexed = store.source_uris("document")
    paths = list(
        iter_supported_paths(
            config.get("document_roots") or [],
            config.get("excluded_directories") or [],
            config.get("excluded_document_paths") or [],
        )
    )
    discovered = {str(path.resolve()): path for path in paths}
    missing = sorted(set(discovered) - indexed)
    max_bytes = int(config.get("max_file_bytes", 104857600))
    oversized: List[str] = []
    empty: List[str] = []
    extraction_errors: List[Dict[str, str]] = []
    missing_indexable: List[str] = []
    for value in missing:
        path = discovered[value]
        try:
            if path.stat().st_size > max_bytes:
                oversized.append(value)
                continue
            content = extract_file(path, max_bytes)
            if not content or not content.strip():
                empty.append(value)
            else:
                missing_indexable.append(value)
        except Exception as error:
            extraction_errors.append({"source": value, "error": str(error)[:300]})
    return {
        "ok": not missing_indexable and not extraction_errors,
        "discovered_supported": len(discovered),
        "indexed_current": len(set(discovered).intersection(indexed)),
        "indexed_stale_or_external": len(indexed - set(discovered)),
        "ignored_empty": len(empty),
        "ignored_oversized": len(oversized),
        "missing_indexable": len(missing_indexable),
        "extraction_errors": len(extraction_errors),
        "missing_indexable_examples": missing_indexable[:20],
        "extraction_error_examples": extraction_errors[:20],
    }


def _ocr_document_coverage(config: Dict[str, Any], store: KnowledgeStore) -> Dict[str, Any]:
    indexed = store.source_uris("document")
    paths = list(
        iter_supported_paths(
            config.get("ocr_document_roots") or [],
            config.get("excluded_directories") or [],
            config.get("excluded_document_paths") or [],
            supported_extensions=OCR_IMAGE_EXTENSIONS,
            excluded_directory_suffixes=OCR_EXCLUDED_PACKAGE_SUFFIXES,
        )
    )
    discovered = {str(path.resolve()): path for path in paths}
    missing = sorted(set(discovered) - indexed)
    max_bytes = int(
        config.get("ocr_max_file_bytes", config.get("max_file_bytes", 104857600))
    )
    oversized: List[str] = []
    empty: List[str] = []
    extraction_errors: List[Dict[str, str]] = []
    missing_indexable: List[str] = []
    for value in missing:
        path = discovered[value]
        try:
            if path.stat().st_size > max_bytes:
                oversized.append(value)
                continue
            content = _extract_image_ocr(path)
            if not content or not content.strip():
                empty.append(value)
            else:
                missing_indexable.append(value)
        except Exception as error:
            extraction_errors.append({"source": value, "error": str(error)[:300]})
    return {
        "ok": not missing_indexable and not extraction_errors,
        "discovered_images": len(discovered),
        "indexed_current": len(set(discovered).intersection(indexed)),
        "ignored_empty": len(empty),
        "ignored_oversized": len(oversized),
        "missing_indexable": len(missing_indexable),
        "extraction_errors": len(extraction_errors),
        "missing_indexable_examples": missing_indexable[:20],
        "extraction_error_examples": extraction_errors[:20],
    }


def _session_coverage(config: Dict[str, Any], store: KnowledgeStore) -> Dict[str, Any]:
    expected: Dict[str, set] = {}
    for selected in ("codex", "claude", "opencode", "antigravity", "hermes"):
        for document in iter_sources(config, selected):
            expected.setdefault(document.source_type, set()).add(document.source_uri)
    sources: Dict[str, Dict[str, Any]] = {}
    missing_total = 0
    for source_type, expected_uris in sorted(expected.items()):
        indexed = store.source_uris(source_type)
        missing = sorted(expected_uris - indexed)
        missing_total += len(missing)
        sources[source_type] = {
            "discovered": len(expected_uris),
            "indexed_current": len(expected_uris.intersection(indexed)),
            "indexed_stale": len(indexed - expected_uris),
            "missing": len(missing),
            "missing_examples": missing[:10],
        }
    return {"ok": missing_total == 0, "missing_total": missing_total, "sources": sources}


def _external_source_coverage(
    config: Dict[str, Any], store: KnowledgeStore
) -> Dict[str, Any]:
    """Compare each explicitly enabled external source with the local database.

    The report intentionally contains counts and exception classes only. Source
    URIs can contain private domains, message identifiers, or document IDs and
    therefore must never be included in verification output.
    """
    sources: Dict[str, Dict[str, Any]] = {}
    configured_count = 0
    enabled_count = 0

    for source_type, config_keys, selected in EXTERNAL_SOURCE_SPECS:
        configured_settings = [
            (config_key, config.get(config_key))
            for config_key in config_keys
            if isinstance(config.get(config_key), dict) and config.get(config_key)
        ]
        if not configured_settings:
            continue
        configured_count += len(configured_settings)
        enabled_settings = [
            (config_key, raw_settings)
            for config_key, raw_settings in configured_settings
            if raw_settings.get("enabled", True)
        ]
        if not enabled_settings:
            sources[source_type] = {
                "ok": True,
                "enabled": False,
                "status": "disabled",
            }
            continue

        enabled_count += len(enabled_settings)
        indexed = store.source_uris(source_type)
        started_at = time.monotonic()
        source_config = config
        raw_settings = enabled_settings[0][1]
        config_key = enabled_settings[0][0]
        if source_type == "paperless" and raw_settings.get("fail_soft", True):
            # Verification must distinguish an empty Paperless instance from a
            # failed SSH/container/database read. The ingestion adapter's
            # fail-soft behavior remains unchanged.
            source_config = deepcopy(config)
            source_config[config_key]["fail_soft"] = False
        elif source_type == "email":
            source_config = deepcopy(config)
            source_config[config_key]["_inventory_only"] = True

        discovered = set()
        documents_seen = 0
        duplicate_uris = 0
        invalid_uris = 0
        unexpected_source_types = 0
        diagnostic_codes: List[str] = []
        error_type: Optional[str] = None
        try:
            diagnostics: List[Dict[str, Any]] = []
            diagnostic_iterator = DIAGNOSTIC_SOURCE_ITERATORS.get(source_type)
            if diagnostic_iterator is not None:
                source_documents = diagnostic_iterator(
                    raw_settings,
                    diagnostics=diagnostics,
                )
            else:
                source_documents = iter_sources(source_config, selected)
            for document in source_documents:
                documents_seen += 1
                if document.source_type != source_type:
                    unexpected_source_types += 1
                    continue
                source_uri = document.source_uri
                if not isinstance(source_uri, str) or not source_uri:
                    invalid_uris += 1
                    continue
                if source_uri in discovered:
                    duplicate_uris += 1
                discovered.add(source_uri)
            diagnostic_codes = sorted(
                {
                    str(item.get("code"))
                    for item in diagnostics
                    if isinstance(item, dict)
                    and SAFE_DIAGNOSTIC_CODE.fullmatch(str(item.get("code", "")))
                }
            )
        except Exception as error:
            # Never expose exception text: remote diagnostics or paths may
            # contain credentials or other private source details.
            error_type = type(error).__name__

        duration_seconds = round(time.monotonic() - started_at, 3)
        if error_type is not None or diagnostic_codes:
            sources[source_type] = {
                "ok": False,
                "enabled": True,
                "status": "source_error",
                "error_type": error_type or "SourceDiagnostic",
                "diagnostic_codes": diagnostic_codes,
                "indexed": len(indexed),
                "duration_seconds": duration_seconds,
            }
            continue

        attachment_details: Dict[str, int] = {}
        if source_type == "email":
            discovered_messages, discovered_attachments = _email_uri_sets(discovered)
            indexed_messages, indexed_attachments = _email_uri_sets(indexed)
            missing = discovered_messages - indexed_messages
            stale_messages = indexed_messages - discovered_messages
            stale_attachments = indexed_attachments - discovered_attachments
            stale_count = len(stale_messages) + sum(
                1
                for value in indexed
                if EMAIL_ATTACHMENT_MARKER in value
                and EMAIL_PART_SUFFIX.sub("", value) in stale_attachments
            )
            indexed_current = len(discovered_messages.intersection(indexed_messages)) + sum(
                1
                for value in indexed
                if EMAIL_ATTACHMENT_MARKER in value
                and EMAIL_PART_SUFFIX.sub("", value) in discovered_attachments
            )
            attachment_details = {
                "attachment_candidates": len(discovered_attachments),
                "indexed_attachment_bases": len(indexed_attachments),
                "stale_attachment_bases": len(stale_attachments),
            }
        else:
            missing = discovered - indexed
            stale_count = len(indexed - discovered)
            indexed_current = len(discovered.intersection(indexed))
        empty_source = not discovered
        allow_empty = bool(raw_settings.get("allow_empty", False))
        source_ok = (
            (not empty_source or allow_empty)
            and not missing
            and stale_count == 0
            and duplicate_uris == 0
            and invalid_uris == 0
            and unexpected_source_types == 0
        )
        if empty_source:
            status = "expected_empty" if allow_empty else "empty_source"
        elif missing or stale_count:
            status = "coverage_mismatch"
        elif duplicate_uris or invalid_uris or unexpected_source_types:
            status = "invalid_source_inventory"
        else:
            status = "ok"
        sources[source_type] = {
            "ok": source_ok,
            "enabled": True,
            "status": status,
            "allow_empty": allow_empty,
            "discovered": len(discovered),
            "documents_seen": documents_seen,
            "indexed_current": indexed_current,
            "indexed_stale": stale_count,
            "missing": len(missing),
            "duplicate_source_uris": duplicate_uris,
            "invalid_source_uris": invalid_uris,
            "unexpected_source_types": unexpected_source_types,
            "duration_seconds": duration_seconds,
            **attachment_details,
        }

    return {
        "ok": all(source["ok"] for source in sources.values()),
        "configured": configured_count,
        "enabled": enabled_count,
        "sources": sources,
    }


def verify(config: Dict[str, Any]) -> Dict[str, Any]:
    embedder = OllamaEmbeddings(
        str(config.get("ollama_url", "http://127.0.0.1:11434")),
        str(config["embedding_model"]),
        int(config.get("embedding_timeout", 600)),
    )
    embedding = embedder.health()
    store = KnowledgeStore(
        Path(str(config["database"])),
        int(embedding["dimensions"]),
        read_only=True,
    )
    try:
        stats = store.stats()
        integrity = store.integrity()
        secret_audit = store.secret_audit()
        document_coverage = _document_coverage(config, store)
        ocr_document_coverage = _ocr_document_coverage(config, store)
        session_coverage = _session_coverage(config, store)
        external_source_coverage = _external_source_coverage(config, store)
        life_graph = _life_graph_audit(config, store)
        onenote_audit = _onenote_audit(config)
        required_sources = set(config.get("required_source_types") or [])
        present_sources = set(stats.get("by_source") or {})
        missing_sources = sorted(required_sources - present_sources)
        max_age = int(config.get("max_index_age_seconds", 172800))
        last_indexed = stats.get("last_indexed_at") or 0
        freshness_ok = bool(last_indexed and time.time() - float(last_indexed) <= max_age)
        retrieval_checks: List[Dict[str, Any]] = []
        for check in config.get("verification_queries") or []:
            query = str(check["query"])
            results = store.search(query, embedder.embed_query(query), int(check.get("limit", 8)))
            terms = [str(term).lower() for term in check.get("expected_terms") or []]
            expected_sources = set(check.get("expected_source_types") or [])
            matched = False
            for result in results:
                haystack = (result.get("title", "") + "\n" + result.get("content", "")).lower()
                term_match = not terms or any(term in haystack for term in terms)
                source_match = not expected_sources or result.get("source_type") in expected_sources
                if term_match and source_match:
                    matched = True
                    break
            retrieval_checks.append(
                {
                    "query": query,
                    "ok": matched,
                    "result_count": len(results),
                    "top_source": results[0]["source_uri"] if results else None,
                }
            )
        retrieval_ok = bool(retrieval_checks) and all(check["ok"] for check in retrieval_checks)
        ok = (
            embedding["reachable"]
            and integrity["ok"]
            and secret_audit["ok"]
            and document_coverage["ok"]
            and ocr_document_coverage["ok"]
            and session_coverage["ok"]
            and external_source_coverage["ok"]
            and life_graph["ok"]
            and onenote_audit["ok"]
            and not missing_sources
            and freshness_ok
            and retrieval_ok
        )
        return {
            "ok": ok,
            "embedding": embedding,
            "stats": stats,
            "integrity": integrity,
            "secret_audit": secret_audit,
            "document_coverage": document_coverage,
            "ocr_document_coverage": ocr_document_coverage,
            "session_coverage": session_coverage,
            "external_source_coverage": external_source_coverage,
            "life_graph": life_graph,
            "onenote_audit": onenote_audit,
            "missing_source_types": missing_sources,
            "freshness_ok": freshness_ok,
            "retrieval_checks": retrieval_checks,
            "verified_at": time.time(),
        }
    finally:
        store.close()

"""Portable full-text profiles. Never discover personal data outside configured roots."""

import hashlib
import json
import os
import re
import sqlite3
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Iterator, List

from .extractors import SUPPORTED_EXTENSIONS, extract_file
from .models import Document
from .session_sources import iter_codex_sessions
from .store import KnowledgeStore, document_id


SCHEMA = 2


def root_id(config: dict) -> str:
    return hashlib.sha256(os.fsencode(Path(config["database"]).parent.parent)).hexdigest()


def check_version(meta: dict) -> None:
    if meta.get("embedding_dimensions") != "0" or meta.get("profile_schema") not in {"1", str(SCHEMA)}:
        raise ValueError("Inkompatibles Indexschema.")


def _upgrade(store: KnowledgeStore) -> None:
    meta = dict(store.connection.execute("SELECT key,value FROM metadata"))
    if "profile_schema" in meta:
        check_version(meta)
    with store.connection:
        store.connection.execute(
            "CREATE TABLE IF NOT EXISTS profile_sources ("
            "name TEXT PRIMARY KEY, state TEXT NOT NULL, documents INTEGER NOT NULL)"
        )
        if meta.get("profile_schema") == "1":
            store.connection.executemany(
                "INSERT OR REPLACE INTO profile_sources VALUES (:name, :state, :documents)",
                json.loads(meta["source_status"]),
            )
        store.connection.execute("DELETE FROM metadata WHERE key='source_status'")
        store.connection.execute(
            "INSERT OR REPLACE INTO metadata VALUES ('profile_schema',?)", (str(SCHEMA),)
        )


def _record_failure(target: Path, config: dict, records: list, category: str) -> None:
    result = {"scope": config["scope"], "time": time.time(), "sources": records, "category": category}
    with tempfile.TemporaryDirectory(dir=target.parent, prefix=".report-") as directory:
        pending = Path(directory) / "failure.json"
        pending.write_text(json.dumps(result), encoding="utf-8")
        pending.chmod(0o600)
        os.replace(pending, target.with_suffix(".failure.json"))


def failure(config: dict) -> dict:
    path = Path(config["database"]).with_suffix(".failure.json")
    if not path.is_file() or path.is_symlink():
        return {}
    raw = json.loads(path.read_text(encoding="utf-8"))
    if raw.get("scope") != config["scope"]:
        return {}
    return {"time": raw["time"], "category": raw["category"],
            "sources": [v for v in raw["sources"] if v["name"] in config["allowed_sources"]]}


def init_example(directory: Path) -> Path:
    root = directory.resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    for folder in ("vault", "documents", "sessions/archived"):
        (root / folder).mkdir(parents=True, mode=0o700)
    (root / "vault/garten.md").write_text(
        "# Garten\nDie Kräuterspirale steht neben der Regentonne.\n", encoding="utf-8"
    )
    (root / "documents/buehne.txt").write_text(
        "Die Beleuchtungsprobe im Theater beginnt am Dienstag um zehn Uhr.\n",
        encoding="utf-8",
    )
    events = [
        {"type": "session_meta", "payload": {"id": "demo-radio", "cwd": "Radio"}},
        {"type": "event_msg", "payload": {"type": "user_message", "message": "Was wird verlötet?"}},
        {"type": "event_msg", "payload": {"type": "agent_message", "message": "Die Antennenbuchse kommt auf die Rückseite."}},
    ]
    (root / "sessions/archived/probe.jsonl").write_text(
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in events), encoding="utf-8"
    )
    config = {
        "index_mode": "fulltext",
        "sources": [
            {"name": "notizen", "kind": "obsidian", "path": "vault", "project": "Garten"},
            {"name": "lokal", "kind": "document", "path": "documents", "project": "Theater"},
            {"name": "codex", "kind": "codex", "path": "sessions", "project": "Radio"},
            {"name": "anhang", "kind": "document", "path": "attachments", "project": "Theater", "optional": True},
        ],
        "excluded": [],
    }
    target = root / "config.json"
    target.write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return target


def _inside(root: Path, relative: str) -> Path:
    path = Path(relative)
    if path.is_absolute() or ".." in path.parts or not path.parts:
        raise ValueError("Bitte einen relativen Pfad im Profil angeben.")
    candidate = root / path
    if candidate.resolve() != candidate or not candidate.is_relative_to(root):
        raise ValueError("Verknüpfungen außerhalb des Profils sind nicht zulässig.")
    return candidate


def resolve_profile(root: Path, raw: Dict[str, Any]) -> Dict[str, Any]:
    items = raw.get("sources")
    if not isinstance(items, list) or not items:
        raise ValueError("Mindestens eine Quelle angeben.")
    sources = []
    names = set()
    for entry in items:
        name = entry.get("name", "")
        if not re.fullmatch(r"[a-z][a-z0-9_-]{0,47}", name) or name in names:
            raise ValueError("Eindeutige Quellennamen werden benötigt.")
        names.add(name)
        if entry.get("kind") not in {"obsidian", "codex", "document"} or not entry.get("project"):
            raise ValueError("Quelle ohne unterstütztes Format oder Projekt.")
        directory = _inside(root, entry["path"])
        if directory.relative_to(root).parts[0] == "state" or any(
            old["directory"].is_relative_to(directory) or directory.is_relative_to(old["directory"])
            for old in sources
        ):
            raise ValueError("Quellen dürfen sich nicht überschneiden.")
        sources.append({**entry, "directory": directory})
    if int(raw.get("max_bytes", 16 * 1024 * 1024)) < 1:
        raise ValueError("Die Dateigrenze muss positiv sein.")
    granted = raw.get("allowed_sources", sorted(names))
    if not isinstance(granted, list) or not all(isinstance(v, str) and v in names for v in granted):
        raise ValueError("Unbekannte oder ungültige Quellfreigabe.")
    scope = {k: raw.get(k) for k in ("sources", "excluded", "max_bytes")}
    fingerprint = hashlib.sha256(json.dumps(scope, sort_keys=True).encode()).hexdigest()
    return {
        "index_mode": "fulltext",
        "scope": fingerprint,
        "restricted": "allowed_sources" in raw,
        "allowed_sources": sorted(set(granted)),
        "database": str(_inside(root, "state/index.sqlite")),
        "embedding_model": "disabled",
        "sources": sources,
        "excluded": [_inside(root, value) for value in raw.get("excluded", [])],
        "max_bytes": int(raw.get("max_bytes", 16 * 1024 * 1024)),
    }


def _entries(source: dict, config: dict) -> Iterator[Document]:
    base = source["directory"]
    if base.resolve() != base:
        raise ValueError("Quelle verschoben")
    if source["kind"] == "codex":
        yield from iter_codex_sessions(
            str(base), excluded=config["excluded"], max_bytes=config["max_bytes"], strict=True
        )
        return

    def fail(error: OSError) -> None:
        raise error

    for directory, subdirs, names in os.walk(base, onerror=fail):
        root = Path(directory)
        subdirs[:] = sorted(
            name for name in subdirs
            if not name.startswith(".") and not (root / name).is_symlink()
            and root / name not in config["excluded"]
        )
        for name in sorted(names):
            path = root / name
            if (name.startswith(".") or path.suffix.lower() not in SUPPORTED_EXTENSIONS
                    or path.is_symlink() or not path.is_file() or path.resolve() != path
                    or any(path.is_relative_to(p) for p in config["excluded"])):
                continue
            stat = path.stat()
            text = extract_file(path, config["max_bytes"])
            if text and text.strip():
                yield Document(
                    source_type=source["kind"], source_uri=str(path), title=path.stem,
                    content=text, created_at=getattr(stat, "st_birthtime", None), modified_at=stat.st_mtime,
                    metadata={"extension": path.suffix.lower(), "size": stat.st_size},
                )


def _populate(store: KnowledgeStore, config: dict, records: List[dict]) -> dict:
    seen = set()
    updated = skipped = redactions = 0
    for source in config["sources"]:
        record = {"name": source["name"], "state": "indexing", "documents": 0}
        records.append(record)
        try:
            if not source["directory"].is_dir():
                record["state"] = "missing"
                if source.get("optional") is True:
                    continue
                raise FileNotFoundError("Pflichtquelle fehlt")
            for doc in _entries(source, config):
                key = document_id(doc)
                if key in seen:
                    continue
                doc.metadata["profile_source"] = source["name"]
                doc.project = source["project"]
                result = store.upsert(doc, None, 3200, 320, 8)
                seen.add(key)
                updated += result["updated"]
                skipped += result["skipped"]
                redactions += result["redactions"]
                record["documents"] += 1
            record["state"] = "ok"
        except Exception as error:
            if record["state"] == "indexing":
                record["state"] = "failed"
            record["error"] = type(error).__name__
    errors = [{"source": entry["name"], "error": entry["error"]} for entry in records if "error" in entry]
    if errors:
        _record_failure(Path(config["database"]), config, records, errors[0]["error"])
        return {"sources": records, "errors": errors, "integrity": {"ok": False}}
    pruned = store.prune_missing({"document", "obsidian", "session_codex"}, seen)
    finished = time.time()
    with store.connection:
        store.connection.executemany("INSERT OR REPLACE INTO metadata(key,value) VALUES (?,?)", [
            ("scope", config["scope"]), ("last_success", str(finished)),
            ("root_id", root_id(config)),
        ])
        store.connection.execute("DELETE FROM profile_sources")
        store.connection.executemany(
            "INSERT INTO profile_sources VALUES (:name, :state, :documents)", records
        )
    integrity = store.integrity()
    if not integrity["ok"] or store.stats()["documents"] != len(seen):
        raise RuntimeError("Indexprüfung fehlgeschlagen.")
    return {
        "sources": records, "last_success": finished, "errors": [], "documents_seen": len(seen),
        "documents_updated": updated, "documents_skipped": skipped, "documents_pruned": pruned,
        "redactions": redactions, "integrity": integrity,
    }


def sync_profile(config: dict, rebuild: bool = False) -> dict:
    if config["restricted"]:
        raise PermissionError("Lesendes Profil darf keinen Index schreiben.")
    target = Path(config["database"])
    if target.is_symlink() or target.resolve() != target:
        raise ValueError("Ungültiges Indexziel")
    records: List[dict] = []
    with tempfile.TemporaryDirectory(dir=target.parent, prefix=".sync-") as tmp:
        pending = Path(tmp) / "index.sqlite"
        if target.exists():
            existing = sqlite3.connect(target.as_uri() + "?mode=ro", uri=True)
            try:
                check_version(dict(existing.execute("SELECT key,value FROM metadata")))
            finally:
                existing.close()
        if target.exists() and not rebuild:
            source = sqlite3.connect(target.as_uri() + "?mode=ro", uri=True)
            out = sqlite3.connect(pending)
            try:
                source.backup(out)
            finally:
                out.close()
                source.close()
        store = KnowledgeStore(pending, 0)
        try:
            _upgrade(store)
            result = _populate(store, config, records)
        except Exception as error:
            category = type(error).__name__
            _record_failure(target, config, records, category)
            return {"sources": records, "errors": [{"error": category}],
                    "integrity": {"ok": False}}
        finally:
            store.close()
        if result.get("errors"):
            return result
        with pending.open("rb") as handle:
            os.fsync(handle.fileno())
        os.replace(pending, target)
        return result


def search(store: KnowledgeStore, config: dict, query: str, limit: int = 8, source_type: str = "") -> List[dict]:
    meta = dict(store.connection.execute("SELECT key,value FROM metadata"))
    check_version(meta)
    if (meta.get("scope") != config["scope"] or store.dimensions
            or meta.get("root_id", root_id(config)) != root_id(config)):
        raise PermissionError("Die Quellenkonfiguration erfordert einen neuen Abgleich.")
    rows = store.search_fulltext(
        query, max(1, min(int(limit), 30)), source_type, allowed_sources=config["allowed_sources"]
    )
    for row in rows:
        row["citation"] = {
            field: row[field] for field in
            ("source_uri", "source_type", "project", "session_id", "modified_at", "created_at")
        }
        row["preview"] = " ".join(row["content"].split())[:240]
    return rows


def status(store: KnowledgeStore, config: dict) -> dict:
    data = dict(store.connection.execute("SELECT key,value FROM metadata"))
    check_version(data)
    if data.get("scope") != config["scope"] or data.get("root_id", root_id(config)) != root_id(config):
        return {"ok": False, "error": "resync_required"}
    if data["profile_schema"] == "1":
        rows = json.loads(data["source_status"])
    else:
        rows = [dict(row) for row in store.connection.execute("SELECT * FROM profile_sources ORDER BY rowid")]
    sources = [entry for entry in rows if entry["name"] in config["allowed_sources"]]
    if config["restricted"]:
        return {"ok": True, "index_mode": "fulltext", "restricted": True,
                "embedding": {"enabled": False}, "sources": sources}
    integrity = store.integrity()
    last = float(data["last_success"])
    fault = failure(config)
    if fault.get("time", 0) <= last:
        fault = {}
    stats = store.stats()
    stats.pop("database", None)
    return {
        "index_mode": "fulltext", "embedding": {"enabled": False}, "ok": integrity["ok"] and not fault,
        "schema": int(data["profile_schema"]), "last_failure": fault or None,
        "last_success": last, "sources": sources,
        "integrity": integrity, "store": stats,
    }

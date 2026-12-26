"""Owner-only offline backups. Never replace a live database during restore."""

import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path
from typing import Optional

from .indexer import exclusive_lock
from .profile import SCHEMA, check_version, root_id, sync_profile
from .store import KnowledgeStore


def _digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def _validate(path: Path, config: dict) -> int:
    with closing(KnowledgeStore(path, 0, read_only=True)) as store:
        meta = dict(store.connection.execute("SELECT key,value FROM metadata"))
        check_version(meta)
        if meta.get("scope") != config["scope"] or meta.get("root_id", root_id(config)) != root_id(config):
            raise ValueError("Sicherung gehört zu anderen Quellen.")
        if not store.integrity()["ok"] or not store.health_integrity()["ok"]:
            raise ValueError("Indexprüfung fehlgeschlagen.")
        if store.connection.execute("PRAGMA foreign_key_check").fetchone():
            raise ValueError("Ungültiger Dokumentverweis.")
        return int(meta["profile_schema"])


def _check_path(folder: Path, target: Path, config: dict) -> None:
    if folder.is_symlink() or folder.resolve() != folder:
        raise ValueError("Ungültiger Sicherungspfad.")
    if folder.is_relative_to(target.parent) or any(
        folder.is_relative_to(item["directory"]) for item in config["sources"]
    ):
        raise ValueError("Sicherungen außerhalb von Quellen und Index ablegen.")


def _backup(target: Path, folder: Path, config: dict) -> dict:
    folder.mkdir(mode=0o700, exist_ok=False)
    copy = folder / "index.sqlite"
    with closing(sqlite3.connect(target.as_uri() + "?mode=ro", uri=True)) as source:
        with closing(sqlite3.connect(copy)) as output:
            source.backup(output)
    copy.chmod(0o600)
    schema = _validate(copy, config)
    manifest = {"format": 1, "schema": schema, "sha256": _digest(copy)}
    with (folder / "manifest.json").open("x", encoding="utf-8") as handle:
        json.dump(manifest, handle)
        handle.flush()
        os.fsync(handle.fileno())
    return {"ok": True, **manifest}


def _restore(target: Path, folder: Path, config: dict) -> dict:
    if target.exists() or target.is_symlink():
        raise FileExistsError("Nur in ein leeres Indexziel wiederherstellen.")
    copy, manifest = folder / "index.sqlite", folder / "manifest.json"
    if any(not entry.is_file() or entry.is_symlink() for entry in (copy, manifest)):
        raise ValueError("Sicherung unvollständig.")
    info = json.loads(manifest.read_text(encoding="utf-8"))
    if info.get("format") != 1 or info.get("schema") not in (1, SCHEMA):
        raise ValueError("Unbekanntes Sicherungsformat.")
    with tempfile.TemporaryDirectory(dir=target.parent, prefix=".restore-") as directory:
        candidate = Path(directory) / "index.sqlite"
        shutil.copyfile(copy, candidate)
        candidate.chmod(0o600)
        if _digest(candidate) != info["sha256"] or _validate(candidate, config) != info["schema"]:
            raise ValueError("Prüfsumme oder Schema stimmt nicht überein.")
        with candidate.open("rb") as handle:
            os.fsync(handle.fileno())
        os.link(candidate, target)
    return {"ok": True, "schema": info["schema"]}


def maintain(config: dict, operation: str, folder: Optional[Path] = None) -> dict:
    if config.get("index_mode") != "fulltext" or config["restricted"]:
        raise PermissionError("Nur im Volltextprofil des Eigentümers möglich.")
    target = Path(config["database"])
    if target.resolve() != target:
        raise ValueError("Ungültiger Indexpfad.")
    with exclusive_lock(target.with_suffix(".lock")):
        if operation == "rebuild":
            return sync_profile(config, rebuild=True)
        if folder is None or operation not in {"backup", "restore"}:
            raise ValueError("Ungültiger Wartungsauftrag.")
        folder = folder.expanduser().absolute()
        _check_path(folder, target, config)
        if operation == "backup":
            return _backup(target, folder, config)
        return _restore(target, folder, config)

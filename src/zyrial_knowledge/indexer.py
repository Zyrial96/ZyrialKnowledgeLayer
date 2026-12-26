import fcntl
import json
import os
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Set

from .apple_calendar_source import iter_apple_calendar
from .apple_contacts_source import iter_apple_contacts
from .apple_mail_source import iter_apple_mail
from .apple_messages_source import iter_apple_messages
from .apple_notes_source import iter_apple_notes
from .apple_safari_source import iter_apple_safari_history
from .extractors import iter_document_files, iter_ocr_document_files
from .external_sources import iter_chrome_history, iter_remote_maildir
from .homeassistant_source import iter_homeassistant
from .models import Document
from .paperless_source import iter_paperless_documents
from .session_sources import (
    iter_antigravity_sessions,
    iter_claude_sessions,
    iter_codex_sessions,
    iter_hermes_sessions,
    iter_opencode_sessions,
)
from .store import KnowledgeStore, OllamaEmbeddings, document_id
from .unraid_source import iter_unraid_inventory


@contextmanager
def exclusive_lock(lock_path: Path) -> Iterator[None]:
    lock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor = os.open(lock_path, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("A knowledge sync is already running")
        yield


def iter_sources(
    config: Dict[str, Any],
    selected: str = "all",
    store: Optional[KnowledgeStore] = None,
) -> Iterator[Document]:
    sessions = config.get("sessions") or {}
    if selected in ("all", "documents"):
        seen_document_uris: Set[str] = set()
        documents = iter_document_files(
            config.get("document_roots") or [],
            config.get("excluded_directories") or [],
            int(config.get("max_file_bytes", 104857600)),
            config.get("excluded_document_paths") or [],
            store.document_file_is_current if store is not None else None,
        )
        for document in documents:
            if document.source_uri in seen_document_uris:
                continue
            seen_document_uris.add(document.source_uri)
            yield document
        ocr_documents = iter_ocr_document_files(
            config.get("ocr_document_roots") or [],
            config.get("excluded_directories") or [],
            int(config.get("ocr_max_file_bytes", config.get("max_file_bytes", 104857600))),
            config.get("excluded_document_paths") or [],
            store.document_file_is_current if store is not None else None,
        )
        for document in ocr_documents:
            if document.source_uri in seen_document_uris:
                continue
            seen_document_uris.add(document.source_uri)
            yield document
    if selected in ("all", "codex"):
        yield from iter_codex_sessions(str(sessions.get("codex", "")))
    if selected in ("all", "claude"):
        yield from iter_claude_sessions(str(sessions.get("claude", "")))
    if selected in ("all", "opencode"):
        yield from iter_opencode_sessions(str(sessions.get("opencode", "")))
    if selected in ("all", "antigravity"):
        yield from iter_antigravity_sessions(sessions.get("antigravity") or [])
    if selected in ("all", "hermes") and sessions.get("hermes", {}).get("enabled", True):
        yield from iter_hermes_sessions(sessions.get("hermes") or {})
    remote_maildir = config.get("remote_maildir") or {}
    if selected == "email" or (
        selected == "all" and remote_maildir.get("sync_with_all", False)
    ):
        if remote_maildir.get("enabled", True):
            yield from iter_remote_maildir(
                remote_maildir,
                inventory_only=bool(remote_maildir.get("_inventory_only", False)),
            )
    apple_messages = config.get("apple_messages") or {}
    if selected == "apple-messages" or (
        selected == "all" and apple_messages.get("sync_with_all", False)
    ):
        if apple_messages.get("enabled", True):
            yield from iter_apple_messages(apple_messages)
    apple_mail = config.get("apple_mail") or {}
    if selected == "apple-mail" or (
        selected == "all" and apple_mail.get("sync_with_all", False)
    ):
        if apple_mail.get("enabled", True):
            yield from iter_apple_mail(apple_mail)
    apple_notes = config.get("apple_notes") or {}
    if selected == "apple-notes" or (
        selected == "all" and apple_notes.get("sync_with_all", False)
    ):
        if apple_notes.get("enabled", True):
            yield from iter_apple_notes(apple_notes)
    apple_contacts = config.get("apple_contacts") or {}
    if selected == "apple-contacts" or (
        selected == "all" and apple_contacts.get("sync_with_all", False)
    ):
        if apple_contacts.get("enabled", True):
            yield from iter_apple_contacts(apple_contacts)
    apple_calendar = config.get("apple_calendar") or {}
    if selected == "apple-calendar" or (
        selected == "all" and apple_calendar.get("sync_with_all", False)
    ):
        if apple_calendar.get("enabled", True):
            yield from iter_apple_calendar(apple_calendar)
    chrome_history = config.get("chrome_history") or {}
    if selected == "browser-history" or (
        selected == "all" and chrome_history.get("sync_with_all", False)
    ):
        if chrome_history.get("enabled", True):
            yield from iter_chrome_history(chrome_history)
    safari_history = config.get("apple_safari_history") or {}
    if selected == "browser-history" or (
        selected == "all" and safari_history.get("sync_with_all", False)
    ):
        if safari_history and safari_history.get("enabled", True):
            yield from iter_apple_safari_history(safari_history)
    paperless = config.get("paperless") or {}
    if selected == "paperless" or (
        selected == "all" and paperless.get("sync_with_all", False)
    ):
        if paperless.get("enabled", True):
            yield from iter_paperless_documents(paperless)
    homeassistant = config.get("homeassistant") or {}
    if selected == "homeassistant" or (
        selected == "all" and homeassistant.get("sync_with_all", False)
    ):
        if homeassistant.get("enabled", True):
            yield from iter_homeassistant(homeassistant)
    unraid = config.get("unraid") or {}
    if selected == "unraid" or (
        selected == "all" and unraid.get("sync_with_all", False)
    ):
        if unraid.get("enabled", True):
            yield from iter_unraid_inventory(unraid)


def embedding_chars_for_source(config: Dict[str, Any], source_type: str) -> int:
    configured = config.get(
        "%s_embedding_chars" % source_type,
        config.get("embedding_chars", 0),
    )
    return max(0, int(configured or 0))


def sync(config: Dict[str, Any], selected: str = "all") -> Dict[str, Any]:
    if config.get("index_mode") == "fulltext":
        from .profile import sync_profile
        if config["restricted"]:
            raise PermissionError("Lesendes Profil darf keinen Index schreiben.")
        if selected != "all":
            raise ValueError("Fulltext profiles are synchronized as one set.")
        with exclusive_lock(Path(config["database"]).with_suffix(".lock")):
            return sync_profile(config)
    os.umask(0o077)
    database = Path(str(config["database"])).expanduser()
    lock_path = database.with_suffix(".lock")
    embedder = OllamaEmbeddings(
        str(config.get("ollama_url", "http://127.0.0.1:11434")),
        str(config["embedding_model"]),
        int(config.get("embedding_timeout", 600)),
    )
    health = embedder.health()
    dimensions = int(health["dimensions"])
    counters = {
        "documents_seen": 0,
        "documents_updated": 0,
        "documents_skipped": 0,
        "documents_pruned": 0,
        "chunks_written": 0,
        "redactions": 0,
        "errors": [],
        "started_at": time.time(),
    }
    source_key = selected.replace("-", "_")
    chunk_chars = int(
        config.get("%s_chunk_chars" % source_key, config.get("chunk_chars", 3200))
    )
    chunk_overlap_chars = int(
        config.get(
            "%s_chunk_overlap_chars" % source_key,
            config.get("chunk_overlap_chars", 320),
        )
    )
    embedding_batch_size = int(config.get("embedding_batch_size", 8))
    with exclusive_lock(lock_path):
        store = KnowledgeStore(database, dimensions)
        seen_ids: Set[str] = set()
        source_types: Set[str] = set()
        pending: List[Document] = []

        def flush_pending() -> None:
            if not pending:
                return
            embedding_chars_by_source = {
                document.source_type: embedding_chars_for_source(
                    config,
                    document.source_type,
                )
                for document in pending
            }
            try:
                results = store.upsert_many(
                    pending,
                    embedder,
                    chunk_chars,
                    chunk_overlap_chars,
                    embedding_batch_size,
                    embedding_chars_by_source=embedding_chars_by_source,
                )
                for result in results:
                    counters["documents_updated"] += result["updated"]
                    counters["documents_skipped"] += result["skipped"]
                    counters["chunks_written"] += result["chunks"]
                    counters["redactions"] += result["redactions"]
            except Exception:
                for pending_document in pending:
                    try:
                        result = store.upsert(
                            pending_document,
                            embedder,
                            chunk_chars,
                            chunk_overlap_chars,
                            embedding_batch_size,
                            embedding_chars=embedding_chars_for_source(
                                config,
                                pending_document.source_type,
                            ),
                        )
                        counters["documents_updated"] += result["updated"]
                        counters["documents_skipped"] += result["skipped"]
                        counters["chunks_written"] += result["chunks"]
                        counters["redactions"] += result["redactions"]
                    except Exception as error:
                        counters["errors"].append(
                            {
                                "source": pending_document.source_uri,
                                "error": str(error)[:500],
                            }
                        )
            pending.clear()
        try:
            for document in iter_sources(config, selected, store):
                counters["documents_seen"] += 1
                if counters["documents_seen"] == 1 or counters["documents_seen"] % 25 == 0:
                    print(
                        "Index: %d Dokumente gesehen, %d aktualisiert, %d uebersprungen"
                        % (
                            counters["documents_seen"],
                            counters["documents_updated"],
                            counters["documents_skipped"],
                        ),
                        file=sys.stderr,
                        flush=True,
                    )
                seen_ids.add(document_id(document))
                source_types.add(document.source_type)
                if document.metadata.get("_unchanged"):
                    counters["documents_skipped"] += 1
                    continue
                pending.append(document)
                if len(pending) >= int(config.get("ingestion_document_batch_size", 64)):
                    flush_pending()
            flush_pending()
            if source_types:
                counters["documents_pruned"] = store.prune_missing(source_types, seen_ids)
            counters["store"] = store.stats()
            # Frequent source syncs need a bounded post-write consistency check.
            # The daily verifier still runs the exhaustive PRAGMA integrity_check
            # plus exact vector/FTS membership checks.
            counters["integrity"] = store.routine_integrity()
        finally:
            store.close()
    counters["completed_at"] = time.time()
    counters["duration_seconds"] = round(
        counters["completed_at"] - counters["started_at"], 3
    )
    return counters

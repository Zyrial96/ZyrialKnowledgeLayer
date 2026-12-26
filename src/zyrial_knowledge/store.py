import hashlib
import json
import os
import re
import sqlite3
import time
import urllib.error
import urllib.request
from collections import defaultdict
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

import sqlite_vec
from sqlite_vec import serialize_float32

from .config import ensure_private_path
from .models import Document
from .redact import redact_secrets


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()


def document_id(document: Document) -> str:
    return _hash("%s\0%s" % (document.source_type, document.source_uri))


def _redact_metadata(value: Any) -> Tuple[Any, int]:
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, dict):
        result: Dict[Any, Any] = {}
        redactions = 0
        for key, item in value.items():
            safe_key: Any = key
            if isinstance(key, str):
                safe_key, count = redact_secrets(key)
                redactions += count
            safe_item, count = _redact_metadata(item)
            redactions += count
            result[safe_key] = safe_item
        return result, redactions
    if isinstance(value, (list, tuple)):
        result_list = []
        redactions = 0
        for item in value:
            safe_item, count = _redact_metadata(item)
            redactions += count
            result_list.append(safe_item)
        return result_list, redactions
    return value, 0


def _redact_document(document: Document) -> Tuple[Document, int]:
    redactions = 0

    def safe_text(value: str) -> str:
        nonlocal redactions
        result, count = redact_secrets(value)
        redactions += count
        return result

    metadata, metadata_redactions = _redact_metadata(document.metadata)
    redactions += metadata_redactions
    return (
        Document(
            source_type=safe_text(document.source_type),
            source_uri=safe_text(document.source_uri),
            title=safe_text(document.title),
            content=safe_text(document.content),
            project=safe_text(document.project),
            session_id=safe_text(document.session_id),
            created_at=document.created_at,
            modified_at=document.modified_at,
            metadata=metadata,
        ),
        redactions,
    )


def chunk_text(text: str, chunk_chars: int, overlap_chars: int) -> List[str]:
    cleaned = re.sub(r"\n{4,}", "\n\n\n", text).strip()
    if not cleaned:
        return []
    chunks = []
    start = 0
    length = len(cleaned)
    while start < length:
        end = min(start + chunk_chars, length)
        if end < length:
            boundary = max(
                cleaned.rfind("\n\n", start + chunk_chars // 2, end),
                cleaned.rfind(". ", start + chunk_chars // 2, end),
            )
            if boundary > start:
                end = boundary + 1
        value = cleaned[start:end].strip()
        if value:
            chunks.append(value)
        if end >= length:
            break
        start = max(end - overlap_chars, start + 1)
    return chunks


def sample_embedding_text(text: str, max_chars: int) -> str:
    """Bound only embedding input while retaining beginning, middle, and end."""
    limit = max(0, int(max_chars))
    if limit == 0 or len(text) <= limit:
        return text
    if limit == 1:
        return text[len(text) // 2]
    if limit == 2:
        return text[0] + text[-1]

    separator = "\n...\n"
    separator_chars = len(separator) * 2
    if limit < separator_chars + 3:
        middle_chars = limit - 2
        middle_start = max(0, (len(text) - middle_chars) // 2)
        return text[0] + text[middle_start : middle_start + middle_chars] + text[-1]

    payload_chars = limit - separator_chars
    base_chars = payload_chars // 3
    remainder = payload_chars % 3
    beginning_chars = base_chars + (1 if remainder > 0 else 0)
    middle_chars = base_chars + (1 if remainder > 1 else 0)
    ending_chars = base_chars
    middle_start = max(0, (len(text) - middle_chars) // 2)
    return separator.join(
        (
            text[:beginning_chars],
            text[middle_start : middle_start + middle_chars],
            text[-ending_chars:],
        )
    )


class EmbeddingBatchRejected(RuntimeError):
    """The embedding backend rejected a batch that may succeed when split."""


class OllamaEmbeddings:
    def __init__(self, base_url: str, model: str, timeout: int = 600) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = timeout

    def _request(self, inputs: Sequence[str]) -> List[List[float]]:
        payload = json.dumps(
            {
                "model": self.model,
                "input": list(inputs),
                "keep_alive": "30m",
                "truncate": True,
            }
        ).encode("utf-8")
        result: Dict[str, Any] = {}
        last_error: Optional[BaseException] = None
        for attempt in range(3):
            request = urllib.request.Request(
                self.base_url + "/api/embed",
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    result = json.loads(response.read().decode("utf-8"))
                last_error = None
                break
            except urllib.error.HTTPError as error:
                if error.code in (400, 413):
                    raise EmbeddingBatchRejected(
                        "Ollama rejected an embedding batch with HTTP %d" % error.code
                    )
                last_error = error
                if attempt < 2:
                    time.sleep(float(attempt + 1))
            except (urllib.error.URLError, TimeoutError, OSError) as error:
                last_error = error
                if attempt < 2:
                    time.sleep(float(attempt + 1))
        if last_error is not None:
            raise RuntimeError("Ollama embedding request failed after 3 attempts: %s" % last_error)
        embeddings = result.get("embeddings")
        if not isinstance(embeddings, list) or len(embeddings) != len(inputs):
            raise RuntimeError("Ollama returned an invalid embedding response")
        return embeddings

    def embed_documents(self, values: Sequence[str]) -> List[List[float]]:
        try:
            return self._request(values)
        except EmbeddingBatchRejected:
            if len(values) == 1:
                value = values[0]
                if len(value) <= 256:
                    raise
                target = max(256, len(value) // 2)
                prefix = target // 2
                suffix = target - prefix
                shortened = value[:prefix] + "\n...\n" + value[-suffix:]
                return self.embed_documents([shortened])
            midpoint = max(1, len(values) // 2)
            return self.embed_documents(values[:midpoint]) + self.embed_documents(
                values[midpoint:]
            )

    def embed_query(self, value: str) -> List[float]:
        instruction = (
            "Instruct: Finde relevante persoenliche Fakten, Projektkontext, "
            "fruehere Entscheidungen und Arbeitsablaeufe.\nQuery: " + value
        )
        return self._request([instruction])[0]

    def health(self) -> Dict[str, Any]:
        vector = self.embed_query("Gesundheitspruefung des lokalen Wissensindex")
        return {"model": self.model, "dimensions": len(vector), "reachable": True}

    def probe(self, dimensions: int, timeout: float = 3.0) -> Dict[str, Any]:
        """Check Ollama availability without queueing an embedding job."""
        request = urllib.request.Request(
            self.base_url + "/api/version",
            method="GET",
        )
        try:
            with urllib.request.urlopen(
                request,
                timeout=max(0.1, min(float(timeout), self.timeout)),
            ) as response:
                result = json.loads(response.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as error:
            raise RuntimeError("Ollama health probe failed: %s" % error)
        return {
            "model": self.model,
            "dimensions": int(dimensions),
            "reachable": True,
            "probe": "api-version",
            "version": str(result.get("version") or ""),
        }


class KnowledgeStore:
    def __init__(
        self,
        database: Path,
        dimensions: int,
        read_only: bool = False,
        timeout: float = 60.0,
    ) -> None:
        self.database = database.expanduser()
        self.dimensions = int(dimensions)
        if self.dimensions < 0:
            raise ValueError("Invalid dimensions")
        self.read_only = bool(read_only)
        if self.read_only:
            if not self.database.is_file():
                raise RuntimeError(
                    "Knowledge database does not exist: %s" % self.database
                )
            database_uri = self.database.resolve().as_uri() + "?mode=ro"
            self.connection = sqlite3.connect(
                database_uri,
                timeout=float(timeout),
                uri=True,
            )
        else:
            ensure_private_path(self.database.parent, directory=True)
            self.connection = sqlite3.connect(
                str(self.database),
                timeout=float(timeout),
            )
        self.connection.row_factory = sqlite3.Row
        if self.dimensions:
            self.connection.enable_load_extension(True)
            sqlite_vec.load(self.connection)
            self.connection.enable_load_extension(False)
        self.connection.execute("PRAGMA foreign_keys=ON")
        if self.read_only:
            self.connection.execute("PRAGMA query_only=ON")
            self._validate_read_schema()
        else:
            self._initialize()
            ensure_private_path(self.database)

    @classmethod
    def stored_dimensions(cls, database: Path, timeout: float = 5.0) -> int:
        database = database.expanduser()
        if not database.is_file():
            raise RuntimeError("Knowledge database does not exist: %s" % database)
        connection = sqlite3.connect(
            database.resolve().as_uri() + "?mode=ro",
            timeout=float(timeout),
            uri=True,
        )
        try:
            row = connection.execute(
                "SELECT value FROM metadata WHERE key='embedding_dimensions'"
            ).fetchone()
        except sqlite3.Error as error:
            raise RuntimeError(
                "Knowledge database is not initialized: %s" % error
            )
        finally:
            connection.close()
        if row is None:
            raise RuntimeError(
                "Knowledge database has no embedding dimension metadata"
            )
        try:
            return int(row[0])
        except (TypeError, ValueError):
            raise RuntimeError("Knowledge database has invalid embedding dimensions")

    @contextmanager
    def _read_snapshot(self) -> Iterator[None]:
        if not self.read_only or self.connection.in_transaction:
            yield
            return
        self.connection.execute("BEGIN")
        try:
            yield
        finally:
            self.connection.rollback()

    def _validate_read_schema(self) -> None:
        required = {
            "metadata",
            "documents",
            "chunks",
            "chunks_fts",
        }
        if self.dimensions:
            required.add("chunk_vectors")
        with self._read_snapshot():
            present = {
                str(row[0])
                for row in self.connection.execute(
                    "SELECT name FROM sqlite_master "
                    "WHERE type IN ('table', 'view')"
                )
            }
            missing = sorted(required - present)
            if missing:
                raise RuntimeError(
                    "Knowledge database schema is incomplete: %s"
                    % ", ".join(missing)
                )
            stored = self.connection.execute(
                "SELECT value FROM metadata WHERE key='embedding_dimensions'"
            ).fetchone()
            if stored is None:
                raise RuntimeError(
                    "Knowledge database has no embedding dimension metadata"
                )
            if int(stored[0]) != self.dimensions:
                raise RuntimeError(
                    "Embedding dimension changed from %s to %s; rebuild the index"
                    % (stored[0], self.dimensions)
                )

    def _initialize(self) -> None:
        self.connection.execute("PRAGMA journal_mode=WAL" if self.dimensions else "PRAGMA journal_mode=DELETE")
        self.connection.execute("PRAGMA foreign_keys=ON")
        self.connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS metadata (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS documents (
                id TEXT PRIMARY KEY,
                source_type TEXT NOT NULL,
                source_uri TEXT NOT NULL,
                title TEXT NOT NULL,
                project TEXT NOT NULL DEFAULT '',
                session_id TEXT NOT NULL DEFAULT '',
                created_at REAL,
                modified_at REAL,
                content_hash TEXT NOT NULL,
                metadata_json TEXT NOT NULL,
                raw_chars INTEGER NOT NULL,
                redactions INTEGER NOT NULL DEFAULT 0,
                indexed_at REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS documents_source_type_idx
                ON documents(source_type);
            CREATE INDEX IF NOT EXISTS documents_session_idx
                ON documents(session_id);
            CREATE TABLE IF NOT EXISTS chunks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                document_id TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
                chunk_index INTEGER NOT NULL,
                content TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                title TEXT NOT NULL,
                source_type TEXT NOT NULL,
                project TEXT NOT NULL DEFAULT '',
                UNIQUE(document_id, chunk_index)
            );
            CREATE INDEX IF NOT EXISTS chunks_document_idx ON chunks(document_id);
            CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5(
                content,
                title,
                source_type,
                project,
                tokenize='unicode61 remove_diacritics 2'
            );
            """
        )
        stored = self.connection.execute(
            "SELECT value FROM metadata WHERE key='embedding_dimensions'"
        ).fetchone()
        if stored and int(stored[0]) != self.dimensions:
            raise RuntimeError(
                "Embedding dimension changed from %s to %s; rebuild the index"
                % (stored[0], self.dimensions)
            )
        self.connection.execute(
            "INSERT OR REPLACE INTO metadata(key, value) VALUES('embedding_dimensions', ?)",
            (str(self.dimensions),),
        )
        if self.dimensions:
            self.connection.execute(
                "CREATE VIRTUAL TABLE IF NOT EXISTS chunk_vectors USING vec0(embedding float[%d])"
                % self.dimensions
            )
        self.connection.commit()

    def close(self) -> None:
        self.connection.close()

    def document_state_is_current(
        self,
        doc_id: str,
        content_hash: str,
        document: Document,
        metadata_json: str,
        raw_chars: int,
        redactions: int,
    ) -> bool:
        row = self.connection.execute(
            "SELECT source_type, source_uri, title, project, session_id, "
            "created_at, modified_at, content_hash, metadata_json, raw_chars, redactions "
            "FROM documents WHERE id=?",
            (doc_id,),
        ).fetchone()
        if row is None:
            return False
        return tuple(row) == (
            document.source_type,
            document.source_uri,
            document.title,
            document.project,
            document.session_id,
            document.created_at,
            document.modified_at,
            content_hash,
            metadata_json,
            raw_chars,
            redactions,
        )

    def document_file_is_current(
        self, source_uri: str, modified_at: float, size: int
    ) -> bool:
        row = self.connection.execute(
            "SELECT modified_at, metadata_json, source_uri, title, project, session_id "
            "FROM documents "
            "WHERE source_type='document' AND source_uri=?",
            (source_uri,),
        ).fetchone()
        if row is None or row[0] is None or float(row[0]) != float(modified_at):
            return False
        try:
            metadata = json.loads(str(row[1]) or "{}")
        except (TypeError, ValueError, json.JSONDecodeError):
            return False
        if int(metadata.get("size", -1)) != int(size):
            return False
        for value in row[1:]:
            _safe, redactions = redact_secrets(str(value or ""))
            if redactions:
                return False
        return True

    def repair_persisted_metadata(self) -> Dict[str, int]:
        """Redact legacy document metadata without recomputing content embeddings."""
        repaired_documents = 0
        repaired_chunks = 0
        added_redactions = 0
        rows = self.connection.execute(
            "SELECT id, source_type, source_uri, title, project, session_id, "
            "metadata_json, redactions FROM documents ORDER BY id"
        ).fetchall()
        with self.connection:
            for row in rows:
                doc_id = str(row[0])
                values = []
                redactions = 0
                for value in row[1:6]:
                    safe_value, count = redact_secrets(str(value or ""))
                    values.append(safe_value)
                    redactions += count
                try:
                    metadata = json.loads(str(row[6]) or "{}")
                except (TypeError, ValueError, json.JSONDecodeError):
                    safe_raw_metadata, metadata_redactions = redact_secrets(
                        str(row[6]) or ""
                    )
                    safe_metadata = {
                        "_legacy_metadata_text": safe_raw_metadata,
                    }
                else:
                    safe_metadata, metadata_redactions = _redact_metadata(metadata)
                redactions += metadata_redactions
                metadata_json = json.dumps(safe_metadata, ensure_ascii=False)
                if redactions == 0 and metadata_json == str(row[6]):
                    continue

                source_type, source_uri, title, project, session_id = values
                self.connection.execute(
                    "UPDATE documents SET source_type=?, source_uri=?, title=?, "
                    "project=?, session_id=?, metadata_json=?, redactions=? WHERE id=?",
                    (
                        source_type,
                        source_uri,
                        title,
                        project,
                        session_id,
                        metadata_json,
                        int(row[7] or 0) + redactions,
                        doc_id,
                    ),
                )
                chunk_rows = self.connection.execute(
                    "SELECT id, content FROM chunks WHERE document_id=?",
                    (doc_id,),
                ).fetchall()
                for chunk_row in chunk_rows:
                    chunk_id = int(chunk_row[0])
                    content = str(chunk_row[1])
                    self.connection.execute(
                        "UPDATE chunks SET title=?, source_type=?, project=? WHERE id=?",
                        (title, source_type, project, chunk_id),
                    )
                    self.connection.execute(
                        "DELETE FROM chunks_fts WHERE rowid=?",
                        (chunk_id,),
                    )
                    self.connection.execute(
                        "INSERT INTO chunks_fts("
                        "rowid, content, title, source_type, project"
                        ") VALUES (?, ?, ?, ?, ?)",
                        (chunk_id, content, title, source_type, project),
                    )
                    repaired_chunks += 1
                repaired_documents += 1
                added_redactions += redactions
        return {
            "documents": repaired_documents,
            "chunks": repaired_chunks,
            "redactions": added_redactions,
        }

    def upsert(
        self,
        document: Document,
        embedder: Optional[OllamaEmbeddings],
        chunk_chars: int,
        overlap_chars: int,
        batch_size: int,
        embedding_chars: int = 0,
    ) -> Dict[str, int]:
        return self.upsert_many(
            [document],
            embedder,
            chunk_chars,
            overlap_chars,
            batch_size,
            embedding_chars,
        )[0]

    def upsert_many(
        self,
        documents: Sequence[Document],
        embedder: Optional[OllamaEmbeddings],
        chunk_chars: int,
        overlap_chars: int,
        batch_size: int,
        embedding_chars: int = 0,
        embedding_chars_by_source: Optional[Dict[str, int]] = None,
    ) -> List[Dict[str, int]]:
        """Upsert documents while reusing embeddings for unchanged chunks."""
        prepared: List[Dict[str, Any]] = []
        results: List[Optional[Dict[str, int]]] = [None for _document in documents]
        all_embedding_inputs: List[str] = []
        embedding_targets: List[Tuple[int, int]] = []
        for result_index, document in enumerate(documents):
            raw_chars = len(document.content)
            doc_id = document_id(document)
            safe_document, redaction_count = _redact_document(document)
            content_hash = _hash(safe_document.content)
            metadata_json = json.dumps(safe_document.metadata, ensure_ascii=False)
            if self.document_state_is_current(
                doc_id,
                content_hash,
                safe_document,
                metadata_json,
                raw_chars,
                redaction_count,
            ):
                results[result_index] = {
                    "updated": 0,
                    "skipped": 1,
                    "chunks": 0,
                    "redactions": redaction_count,
                }
                continue
            chunks = chunk_text(safe_document.content, chunk_chars, overlap_chars)
            old_embeddings: Dict[str, List[bytes]] = defaultdict(list)
            if self.dimensions:
                old_rows = self.connection.execute(
                    """
                    SELECT chunks.content_hash, chunk_vectors.embedding
                    FROM chunks
                    JOIN chunk_vectors ON chunk_vectors.rowid = chunks.id
                    WHERE chunks.document_id=?
                    ORDER BY chunks.chunk_index
                    """,
                    (doc_id,),
                ).fetchall()
                for old_row in old_rows:
                    embedding_blob = bytes(old_row[1])
                    if len(embedding_blob) == self.dimensions * 4:
                        old_embeddings[str(old_row[0])].append(embedding_blob)
            embedding_values: List[Optional[Any]] = [None for _chunk in chunks]
            prepared_index = len(prepared)
            prepared.append(
                {
                    "result_index": result_index,
                    "document": safe_document,
                    "doc_id": doc_id,
                    "content_hash": content_hash,
                    "metadata_json": metadata_json,
                    "raw_chars": raw_chars,
                    "redactions": redaction_count,
                    "chunks": chunks,
                    "embedding_values": embedding_values,
                }
            )
            if not self.dimensions:
                continue
            source_embedding_chars = int(embedding_chars)
            if embedding_chars_by_source is not None:
                source_embedding_chars = int(
                    embedding_chars_by_source.get(
                        document.source_type,
                        source_embedding_chars,
                    )
                )
            for chunk_index, chunk in enumerate(chunks):
                reusable = old_embeddings.get(_hash(chunk))
                if reusable:
                    embedding_values[chunk_index] = reusable.pop(0)
                    continue
                embedding_targets.append((prepared_index, chunk_index))
                all_embedding_inputs.append(
                    sample_embedding_text(chunk, source_embedding_chars)
                )

        embeddings: List[List[float]] = []
        effective_batch_size = max(1, int(batch_size))
        for index in range(0, len(all_embedding_inputs), effective_batch_size):
            if embedder is None:
                raise ValueError("A vector index requires an embedding backend.")
            embeddings.extend(
                embedder.embed_documents(
                    all_embedding_inputs[index : index + effective_batch_size]
                )
            )
        if len(embeddings) != len(all_embedding_inputs):
            raise RuntimeError("Embedding count does not match chunk count")
        for vector in embeddings:
            if len(vector) != self.dimensions:
                raise RuntimeError(
                    "Expected %d embedding dimensions, received %d"
                    % (self.dimensions, len(vector))
                )
        for (prepared_index, chunk_index), vector in zip(
            embedding_targets, embeddings
        ):
            prepared[prepared_index]["embedding_values"][chunk_index] = vector

        for item in prepared:
            document = item["document"]
            doc_id = str(item["doc_id"])
            chunks = item["chunks"]
            document_embeddings = item["embedding_values"]
            if self.dimensions and any(vector is None for vector in document_embeddings):
                raise RuntimeError("Missing embedding for document chunk")
            with self.connection:
                old_rows = self.connection.execute(
                    "SELECT id FROM chunks WHERE document_id=?", (doc_id,)
                ).fetchall()
                for row in old_rows:
                    self.connection.execute("DELETE FROM chunks_fts WHERE rowid=?", (row[0],))
                    if self.dimensions:
                        self.connection.execute("DELETE FROM chunk_vectors WHERE rowid=?", (row[0],))
                self.connection.execute("DELETE FROM documents WHERE id=?", (doc_id,))
                self.connection.execute(
                    """
                    INSERT INTO documents(
                        id, source_type, source_uri, title, project, session_id,
                        created_at, modified_at, content_hash, metadata_json,
                        raw_chars, redactions, indexed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        doc_id,
                        document.source_type,
                        document.source_uri,
                        document.title,
                        document.project,
                        document.session_id,
                        document.created_at,
                        document.modified_at,
                        item["content_hash"],
                        item["metadata_json"],
                        item["raw_chars"],
                        item["redactions"],
                        time.time(),
                    ),
                )
                for chunk_index, (content, vector) in enumerate(
                    zip(chunks, document_embeddings)
                ):
                    cursor = self.connection.execute(
                        """
                        INSERT INTO chunks(
                            document_id, chunk_index, content, content_hash,
                            title, source_type, project
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            doc_id,
                            chunk_index,
                            content,
                            _hash(content),
                            document.title,
                            document.source_type,
                            document.project,
                        ),
                    )
                    row_id = int(cursor.lastrowid)
                    self.connection.execute(
                        "INSERT INTO chunks_fts(rowid, content, title, source_type, project) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (
                            row_id,
                            content,
                            document.title,
                            document.source_type,
                            document.project,
                        ),
                    )
                    if self.dimensions:
                        self.connection.execute(
                            "INSERT INTO chunk_vectors(rowid, embedding) VALUES (?, ?)",
                            (
                                row_id,
                                bytes(vector)
                                if isinstance(vector, (bytes, bytearray, memoryview))
                                else serialize_float32(vector),
                            ),
                        )
            results[int(item["result_index"])] = {
                "updated": 1,
                "skipped": 0,
                "chunks": len(chunks),
                "redactions": int(item["redactions"]),
            }
        if any(result is None for result in results):
            raise RuntimeError("Missing upsert result")
        return [result for result in results if result is not None]

    def prune_missing(self, source_types: Set[str], seen_ids: Set[str]) -> int:
        if not source_types:
            return 0
        placeholders = ",".join("?" for _value in source_types)
        rows = self.connection.execute(
            "SELECT id FROM documents WHERE source_type IN (%s)" % placeholders,
            tuple(sorted(source_types)),
        ).fetchall()
        stale = [row[0] for row in rows if row[0] not in seen_ids]
        with self.connection:
            for doc_id in stale:
                chunk_rows = self.connection.execute(
                    "SELECT id FROM chunks WHERE document_id=?", (doc_id,)
                ).fetchall()
                for row in chunk_rows:
                    self.connection.execute("DELETE FROM chunks_fts WHERE rowid=?", (row[0],))
                    if self.dimensions:
                        self.connection.execute("DELETE FROM chunk_vectors WHERE rowid=?", (row[0],))
                self.connection.execute("DELETE FROM documents WHERE id=?", (doc_id,))
        return len(stale)

    def _fts_query(self, query: str) -> str:
        words = re.findall(r"[\wÄÖÜäöüß-]{2,}", query, flags=re.UNICODE)
        return " OR ".join('"%s"' % word.replace('"', '') for word in words[:20])

    def _search_result(
        self,
        row_id: int,
        score: float,
        distance: float,
    ) -> Optional[Dict[str, Any]]:
        row = self.connection.execute(
            """
            SELECT c.id, c.content, c.chunk_index, c.title, c.source_type,
                   c.project, d.source_uri, d.session_id, d.created_at,
                   d.modified_at, d.metadata_json, d.redactions
            FROM chunks c
            JOIN documents d ON d.id = c.document_id
            WHERE c.id=?
            """,
            (row_id,),
        ).fetchone()
        if row is None:
            return None
        return {
            "score": round(score, 8),
            "distance": round(distance, 6),
            "title": row[3],
            "source_type": row[4],
            "source_uri": row[6],
            "project": row[5],
            "session_id": row[7],
            "chunk_index": row[2],
            "created_at": row[8],
            "modified_at": row[9],
            "redactions": row[11],
            "content": row[1],
            "metadata": json.loads(row[10]),
        }

    def search_fulltext(
        self,
        query: str,
        limit: int = 8,
        source_type: str = "",
        *,
        allowed_sources: Optional[Sequence[str]] = None,
    ) -> List[Dict[str, Any]]:
        """Search within granted sources before ranking and limiting candidate rows."""
        raw_query = query.strip()
        if not raw_query or limit < 1 or (allowed_sources is not None and not allowed_sources):
            return []
        filters = ["chunks_fts MATCH ?"]
        values: List[Any] = []
        if source_type:
            filters.append("source_type = ?")
            values.append(source_type)
        if allowed_sources is not None:
            filters.append(
                "rowid IN (SELECT c.id FROM chunks c JOIN documents d ON c.document_id = d.id "
                "WHERE json_extract(d.metadata_json, '$.profile_source') IN (SELECT value FROM json_each(?)))"
            )
            values.append(json.dumps(list(allowed_sources)))
        sql = (
            "SELECT rowid, bm25(chunks_fts) AS score FROM chunks_fts WHERE "
            + " AND ".join(filters)
            + " ORDER BY score, rowid LIMIT ?"
        )

        def execute_fts(fts_query: str) -> List[sqlite3.Row]:
            return self.connection.execute(sql, (fts_query, *values, limit)).fetchall()

        with self._read_snapshot():
            try:
                lexical_rows = execute_fts(raw_query)
            except sqlite3.OperationalError:
                safe_query = self._fts_query(raw_query)
                lexical_rows = execute_fts(safe_query) if safe_query else []
            else:
                if not lexical_rows and allowed_sources is not None and not re.search(
                    r'["*:()]|\b(?:AND|OR|NOT|NEAR)\b', raw_query
                ):
                    safe_query = self._fts_query(raw_query)
                    if safe_query:
                        lexical_rows = execute_fts(safe_query)

            results: List[Dict[str, Any]] = []
            for rank, row in enumerate(lexical_rows):
                bm25_score = float(row[1])
                result = self._search_result(
                    int(row[0]),
                    -bm25_score + (1.0 / float(60 + rank + 1)),
                    -1.0,
                )
                if result is not None:
                    results.append(result)
                if len(results) >= limit:
                    break
        return results

    def search(
        self,
        query: str,
        query_vector: Sequence[float],
        limit: int = 8,
        source_type: str = "",
    ) -> List[Dict[str, Any]]:
        with self._read_snapshot():
            semantic_limit = max(limit * 6, 30)
            semantic_rows = self.connection.execute(
                """
                SELECT rowid, distance
                FROM chunk_vectors
                WHERE embedding MATCH ? AND k = ?
                ORDER BY distance
                """,
                (serialize_float32(query_vector), semantic_limit),
            ).fetchall()
            lexical_rows = []
            fts_query = self._fts_query(query)
            if fts_query:
                lexical_rows = self.connection.execute(
                    """
                    SELECT rowid, bm25(chunks_fts) AS score
                    FROM chunks_fts
                    WHERE chunks_fts MATCH ?
                    ORDER BY score
                    LIMIT ?
                    """,
                    (fts_query, semantic_limit),
                ).fetchall()
            scores: Dict[int, float] = defaultdict(float)
            distances: Dict[int, float] = {}
            for rank, row in enumerate(semantic_rows):
                row_id = int(row[0])
                scores[row_id] += 0.7 / float(60 + rank + 1)
                distances[row_id] = float(row[1])
            for rank, row in enumerate(lexical_rows):
                scores[int(row[0])] += 0.3 / float(60 + rank + 1)
            ranked_ids = sorted(scores, key=scores.get, reverse=True)
            results = []
            for row_id in ranked_ids:
                result = self._search_result(
                    row_id,
                    scores[row_id],
                    distances.get(row_id, -1.0),
                )
                if result is None or (
                    source_type and result["source_type"] != source_type
                ):
                    continue
                results.append(result)
                if len(results) >= limit:
                    break
        return results

    def stats(self) -> Dict[str, Any]:
        with self._read_snapshot():
            documents = self.connection.execute(
                "SELECT COUNT(*) FROM documents"
            ).fetchone()[0]
            chunks = self.connection.execute("SELECT COUNT(*) FROM chunks").fetchone()[0]
            redactions = self.connection.execute(
                "SELECT COALESCE(SUM(redactions), 0) FROM documents"
            ).fetchone()[0]
            by_source = {
                row[0]: row[1]
                for row in self.connection.execute(
                    "SELECT source_type, COUNT(*) FROM documents "
                    "GROUP BY source_type ORDER BY source_type"
                )
            }
            latest = self.connection.execute(
                "SELECT MAX(indexed_at) FROM documents"
            ).fetchone()[0]
        return {
            "database": str(self.database),
            "documents": documents,
            "chunks": chunks,
            "redactions": redactions,
            "by_source": by_source,
            "last_indexed_at": latest,
            "dimensions": self.dimensions,
        }

    def source_uris(self, source_type: str) -> Set[str]:
        with self._read_snapshot():
            return {
                str(row[0])
                for row in self.connection.execute(
                    "SELECT source_uri FROM documents WHERE source_type=?",
                    (source_type,),
                )
            }

    def integrity(self) -> Dict[str, Any]:
        with self._read_snapshot():
            integrity = self.connection.execute("PRAGMA integrity_check").fetchone()[0]
            # Joining every chunk against the vec0/FTS5 virtual tables makes a
            # full integrity pass perform one expensive virtual-table lookup
            # per row. Their shadow row tables are maintained transactionally
            # by the extensions and expose the same rowid membership directly.
            missing_vectors = self.connection.execute(
                "SELECT COUNT(*) FROM chunks c LEFT JOIN chunk_vectors_rowids v "
                "ON v.rowid=c.id WHERE v.rowid IS NULL"
            ).fetchone()[0] if self.dimensions else 0
            missing_fts = self.connection.execute(
                "SELECT COUNT(*) FROM chunks c LEFT JOIN chunks_fts_docsize f "
                "ON f.id=c.id WHERE f.id IS NULL"
            ).fetchone()[0]
        return {
            "sqlite_integrity": integrity,
            "missing_vectors": missing_vectors,
            "missing_fts_rows": missing_fts,
            "ok": integrity == "ok" and missing_vectors == 0 and missing_fts == 0,
        }

    def _bounded_integrity(
        self,
        check_mode: str,
        run_quick_check: bool,
    ) -> Dict[str, Any]:
        with self._read_snapshot():
            integrity = (
                self.connection.execute("PRAGMA quick_check").fetchone()[0]
                if run_quick_check
                else "deferred"
            )
            chunk_row = self.connection.execute(
                "SELECT COUNT(*), MIN(id), MAX(id) FROM chunks"
            ).fetchone()
            vector_row = self.connection.execute(
                "SELECT COUNT(*), MIN(rowid), MAX(rowid) FROM chunk_vectors"
            ).fetchone() if self.dimensions else (0, None, None)
            fts_row = self.connection.execute(
                "SELECT COUNT(*), MIN(rowid), MAX(rowid) FROM chunks_fts"
            ).fetchone()
        chunk_count = int(chunk_row[0])
        vector_count = int(vector_row[0])
        fts_count = int(fts_row[0])
        chunk_bounds = (chunk_row[1], chunk_row[2])
        vector_bounds = (vector_row[1], vector_row[2])
        fts_bounds = (fts_row[1], fts_row[2])
        missing_vectors = max(0, chunk_count - vector_count) if self.dimensions else 0
        missing_fts = max(0, chunk_count - fts_count)
        rowid_bounds_match = (
            (not self.dimensions or chunk_bounds == vector_bounds)
            and chunk_bounds == fts_bounds
        )
        return {
            "sqlite_integrity": integrity,
            "check_mode": check_mode,
            "chunks": chunk_count,
            "vectors": vector_count,
            "fts_rows": fts_count,
            "missing_vectors": missing_vectors,
            "missing_fts_rows": missing_fts,
            "rowid_bounds_match": rowid_bounds_match,
            "ok": (
                (not run_quick_check or integrity == "ok")
                and (not self.dimensions or chunk_count == vector_count)
                and chunk_count == fts_count
                and rowid_bounds_match
            ),
        }

    def routine_integrity(self) -> Dict[str, Any]:
        """Check transactional index membership without scanning the full DB."""
        return self._bounded_integrity("row-counts", False)

    def health_integrity(self) -> Dict[str, Any]:
        """Run bounded integrity checks suitable for an interactive health call."""
        return self._bounded_integrity("quick", True)

    def secret_audit(
        self,
        max_chunks: Optional[int] = None,
    ) -> Dict[str, Any]:
        findings = []
        scanned_documents = 0
        scanned_chunks = 0
        document_sql = (
            "SELECT id, source_type, source_uri, title, project, session_id, "
            "metadata_json FROM documents ORDER BY indexed_at DESC"
        )
        document_parameters: Tuple[Any, ...] = ()
        if max_chunks is not None:
            document_sql += " LIMIT ?"
            document_parameters = (max(0, int(max_chunks)),)
        sql = "SELECT id, document_id, content FROM chunks ORDER BY id DESC"
        parameters: Tuple[Any, ...] = ()
        if max_chunks is not None:
            sql += " LIMIT ?"
            parameters = (max(0, int(max_chunks)),)
        with self._read_snapshot():
            for row in self.connection.execute(
                document_sql,
                document_parameters,
            ):
                scanned_documents += 1
                for field_index, field_name in enumerate(
                    (
                        "source_type",
                        "source_uri",
                        "title",
                        "project",
                        "session_id",
                        "metadata_json",
                    ),
                    start=1,
                ):
                    _redacted, count = redact_secrets(str(row[field_index] or ""))
                    if count:
                        findings.append(
                            {
                                "document_id": row[0],
                                "field": field_name,
                                "matches": count,
                            }
                        )
                        if len(findings) >= 20:
                            break
                if len(findings) >= 20:
                    break
            for row in self.connection.execute(sql, parameters):
                if len(findings) >= 20:
                    break
                scanned_chunks += 1
                _redacted, count = redact_secrets(row[2])
                if count:
                    findings.append(
                        {
                            "chunk_id": row[0],
                            "document_id": row[1],
                            "matches": count,
                        }
                    )
                    if len(findings) >= 20:
                        break
        return {
            "ok": not findings,
            "finding_count": len(findings),
            "findings": findings,
            "scanned_documents": scanned_documents,
            "scanned_chunks": scanned_chunks,
            "complete": max_chunks is None,
        }

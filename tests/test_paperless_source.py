import io
import json
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List

import pytest

from zyrial_knowledge import paperless_source
from zyrial_knowledge.indexer import iter_sources
from zyrial_knowledge.paperless_source import (
    _remote_program,
    iter_paperless_documents,
)


class CaptureInput:
    def __init__(self) -> None:
        self.value = ""
        self.closed = False

    def write(self, value: str) -> int:
        self.value += value
        return len(value)

    def close(self) -> None:
        self.closed = True


class FakeProcess:
    def __init__(self, output: str, error: str = "", return_code: int = 0) -> None:
        self.stdin = CaptureInput()
        self.stdout = io.StringIO(output)
        self.stderr = io.StringIO(error)
        self.return_code = return_code
        self.killed = False
        self.wait_calls = 0

    def wait(self, timeout: Any = None) -> int:
        self.wait_calls += 1
        return self.return_code

    def kill(self) -> None:
        self.killed = True


class HangingOutput:
    def __init__(self) -> None:
        self.closed = False
        self._closed = threading.Event()

    def __iter__(self) -> "HangingOutput":
        return self

    def __next__(self) -> str:
        self._closed.wait()
        raise StopIteration

    def close(self) -> None:
        self.closed = True
        self._closed.set()


class HangingProcess(FakeProcess):
    def __init__(self) -> None:
        super().__init__("")
        self.stdout = HangingOutput()


def _settings(**updates: Any) -> Dict[str, Any]:
    value: Dict[str, Any] = {
        "host": "198.51.100.112",
        "user": "root",
        "container": "paperless-ngx",
        "database": "/usr/src/paperless/data/db.sqlite3",
    }
    value.update(updates)
    return value


def _record(**updates: Any) -> Dict[str, Any]:
    value: Dict[str, Any] = {
        "id": 42,
        "title": "Rechnung",
        "content": "OCR Text",
        "created": "2026-07-20",
        "modified": "2026-07-21T10:11:12+00:00",
        "added": "2026-07-20T09:00:00+00:00",
        "original_filename": "rechnung.pdf",
        "correspondent": "Beispiel GmbH",
        "document_type": "Rechnung",
        "tags": ["Bereich: Einkauf", "Jahr: 2026"],
        "content_truncated": False,
        "tags_truncated": False,
    }
    value.update(updates)
    return value


def _completion(
    records: List[Dict[str, Any]],
    after_id: int = 0,
    has_more: bool = False,
    snapshot_max_id: Any = None,
    total_documents: Any = None,
) -> Dict[str, Any]:
    document_ids = sorted({int(record["id"]) for record in records})
    if snapshot_max_id is None:
        snapshot_max_id = document_ids[-1] if document_ids else 0
    if total_documents is None:
        total_documents = len(document_ids)
    return {
        "_complete": True,
        "documents": len(document_ids),
        "records": len(records),
        "after_id": after_id,
        "next_after_id": document_ids[-1] if document_ids else after_id,
        "has_more": has_more,
        "snapshot_max_id": snapshot_max_id,
        "total_documents": total_documents,
    }


def _page_output(
    records: List[Dict[str, Any]],
    after_id: int = 0,
    has_more: bool = False,
    snapshot_max_id: Any = None,
    total_documents: Any = None,
) -> str:
    values = records + [
        _completion(
            records,
            after_id=after_id,
            has_more=has_more,
            snapshot_max_id=snapshot_max_id,
            total_documents=total_documents,
        )
    ]
    return "".join(json.dumps(value) + "\n" for value in values)


def _create_paperless_database(path: Path) -> None:
    connection = sqlite3.connect(str(path))
    try:
        connection.executescript(
            "CREATE TABLE documents_document ("
            "id INTEGER PRIMARY KEY, title TEXT, content TEXT, created TEXT, "
            "modified TEXT, added TEXT, original_filename TEXT, "
            "correspondent_id INTEGER, document_type_id INTEGER, deleted_at TEXT);"
            "CREATE TABLE documents_correspondent (id INTEGER PRIMARY KEY, name TEXT);"
            "CREATE TABLE documents_documenttype (id INTEGER PRIMARY KEY, name TEXT);"
            "CREATE TABLE documents_tag (id INTEGER PRIMARY KEY, name TEXT);"
            "CREATE TABLE documents_document_tags (document_id INTEGER, tag_id INTEGER);"
        )
        connection.execute(
            "INSERT INTO documents_correspondent VALUES (1, 'Beispiel GmbH')"
        )
        connection.execute("INSERT INTO documents_documenttype VALUES (1, 'Rechnung')")
        connection.execute("INSERT INTO documents_tag VALUES (1, 'Jahr: 2026')")
        connection.execute("INSERT INTO documents_tag VALUES (2, 'Bereich: Einkauf')")
        connection.execute(
            "INSERT INTO documents_document VALUES "
            "(42, 'Rechnung', ?, '2026-07-20', '2026-07-21T10:11:12+00:00', "
            "'2026-07-20T09:00:00+00:00', 'rechnung.pdf', 1, 1, NULL)",
            ("Sichtbarer OCR Text " + ("X" * 1000),),
        )
        connection.execute(
            "INSERT INTO documents_document VALUES "
            "(43, 'Geloescht', 'nicht ausgeben', '2026-07-19', '2026-07-19', "
            "'2026-07-19', 'deleted.pdf', NULL, NULL, '2026-07-20')"
        )
        connection.execute("INSERT INTO documents_document_tags VALUES (42, 1)")
        connection.execute("INSERT INTO documents_document_tags VALUES (42, 2)")
        connection.commit()
    finally:
        connection.close()


def _run_remote_parser(settings: Dict[str, Any]) -> List[Dict[str, Any]]:
    result = subprocess.run(
        [sys.executable, "-"],
        input=_remote_program(settings),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=15,
    )
    assert result.returncode == 0, result.stderr
    return [json.loads(line) for line in result.stdout.splitlines() if line]


def test_remote_parser_reads_active_ocr_and_metadata_without_media(tmp_path: Path) -> None:
    database = tmp_path / "db.sqlite3"
    _create_paperless_database(database)
    before = database.read_bytes()

    records = _run_remote_parser(
        _settings(
            database=str(database),
            max_documents=10,
            max_text_chars=256,
            max_record_bytes=4096,
            max_total_bytes=1024 * 1024,
        )
    )

    assert records[-1]["_complete"] is True
    assert records[-1]["documents"] == 1
    document_records = records[:-1]
    assert records[-1]["records"] == len(document_records)
    assert len(document_records) > 1
    document = document_records[0]
    assert document["id"] == 42
    assert document["content"].startswith("Sichtbarer OCR Text")
    assert len(document["content"]) == 256
    assert all(record["content_truncated"] is False for record in document_records)
    assert len("".join(record["content"] for record in document_records)) > 256
    assert document["correspondent"] == "Beispiel GmbH"
    assert document["document_type"] == "Rechnung"
    assert document["tags"] == ["Bereich: Einkauf", "Jahr: 2026"]
    assert document["original_filename"] == "rechnung.pdf"
    assert "Geloescht" not in json.dumps(records)
    assert "archive" not in json.dumps(records).lower()
    assert before == database.read_bytes()


def test_adapter_uses_fixed_ssh_docker_stream_and_stable_uri(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    record = _record()
    output = "not-json\n" + json.dumps(record) + "\n" + json.dumps(
        _completion([record])
    ) + "\n"
    processes: List[FakeProcess] = []
    commands: List[List[str]] = []

    def fake_popen(command: List[str], **kwargs: Any) -> FakeProcess:
        commands.append(command)
        process = FakeProcess(output)
        processes.append(process)
        return process

    monkeypatch.setattr(paperless_source.subprocess, "Popen", fake_popen)
    settings = _settings(connect_timeout=12, password="must-not-be-sent")
    first = list(iter_paperless_documents(settings))
    second = list(iter_paperless_documents(settings))

    assert len(first) == 1
    assert first[0].source_type == "paperless"
    assert first[0].source_uri == "paperless://198.51.100.112/documents/42"
    assert first[0].source_uri == second[0].source_uri
    assert first[0].project == "paperless"
    assert first[0].session_id == "42"
    assert first[0].metadata["correspondent"] == "Beispiel GmbH"
    assert first[0].metadata["original_filename"] == "rechnung.pdf"
    assert first[0].created_at == 1784505600.0

    assert commands[0][:7] == [
        "ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o",
        "ConnectTimeout=12",
    ]
    assert commands[0][-8:] == [
        "--", "root@198.51.100.112", "docker", "exec", "-i",
        "paperless-ngx", "python3", "-",
    ]
    assert "must-not-be-sent" not in " ".join(commands[0])
    assert "must-not-be-sent" not in processes[0].stdin.value
    assert processes[0].stdin.closed is True


def test_adapter_redacts_secrets_in_content_title_and_metadata(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = "synthetic_test_value_1"
    record = _record(
        title="api_key=%s" % secret,
        content="password=%s" % secret,
        original_filename="token api_key=%s.pdf" % secret,
        tags=["api_key=%s" % secret],
    )
    output = _page_output([record])
    monkeypatch.setattr(
        paperless_source.subprocess,
        "Popen",
        lambda command, **kwargs: FakeProcess(output),
    )

    document = list(iter_paperless_documents(_settings()))[0]
    serialized = json.dumps(
        {"title": document.title, "content": document.content, "metadata": document.metadata}
    )
    assert secret not in serialized
    assert "[REDACTED_SECRET]" in serialized


def test_adapter_keeps_metadata_only_documents_searchable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    output = _page_output([_record(content="")])
    monkeypatch.setattr(
        paperless_source.subprocess,
        "Popen",
        lambda command, **kwargs: FakeProcess(output),
    )

    document = list(iter_paperless_documents(_settings()))[0]
    assert "Title: Rechnung" in document.content
    assert "Correspondent: Beispiel GmbH" in document.content
    assert "Document type: Rechnung" in document.content
    assert "Tags: Bereich: Einkauf, Jahr: 2026" in document.content
    assert "OCR content:" not in document.content


def test_adapter_fails_soft_before_first_record_and_fails_closed_after_partial(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        paperless_source.subprocess,
        "Popen",
        lambda command, **kwargs: FakeProcess(
            json.dumps({"_fatal": "paperless_read_failed"}) + "\n",
            error="api_key=synthetic_test_value_1",
            return_code=3,
        ),
    )
    assert list(iter_paperless_documents(_settings())) == []

    partial = json.dumps(_record()) + "\n"
    monkeypatch.setattr(
        paperless_source.subprocess,
        "Popen",
        lambda command, **kwargs: FakeProcess(partial, return_code=255),
    )
    with pytest.raises(RuntimeError, match="failed"):
        list(iter_paperless_documents(_settings()))


def test_adapter_times_out_and_terminates_a_hung_remote_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    process = HangingProcess()
    monkeypatch.setattr(
        paperless_source.subprocess,
        "Popen",
        lambda command, **kwargs: process,
    )

    started = time.monotonic()
    with pytest.raises(RuntimeError, match="idle timeout"):
        list(
            iter_paperless_documents(
                _settings(read_timeout=1, wait_timeout=1, fail_soft=False)
            )
        )

    assert time.monotonic() - started < 3
    assert process.killed is True
    assert process.stdout.closed is True
    assert process.stderr.closed is True


def test_partial_page_is_rejected_before_any_document_is_yielded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    record = _record()
    incomplete = _completion([record])
    incomplete["records"] = 2
    process = FakeProcess(
        json.dumps(record) + "\n" + json.dumps(incomplete) + "\n"
    )
    monkeypatch.setattr(
        paperless_source.subprocess,
        "Popen",
        lambda command, **kwargs: process,
    )
    documents = iter_paperless_documents(_settings())

    with pytest.raises(RuntimeError, match="validation failed"):
        next(documents)

    assert process.wait_calls == 1
    assert process.stdout.closed is True
    assert process.stderr.closed is True


def test_adapter_paginates_only_after_each_remote_page_is_complete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first_record = _record(id=42, title="Erste Seite")
    second_record = _record(id=51, title="Zweite Seite")
    outputs = [
        _page_output(
            [first_record],
            has_more=True,
            snapshot_max_id=51,
            total_documents=2,
        ),
        _page_output(
            [second_record],
            after_id=42,
            snapshot_max_id=51,
            total_documents=2,
        ),
    ]
    processes: List[FakeProcess] = []

    def fake_popen(command: List[str], **kwargs: Any) -> FakeProcess:
        process = FakeProcess(outputs[len(processes)])
        processes.append(process)
        return process

    monkeypatch.setattr(paperless_source.subprocess, "Popen", fake_popen)
    documents = iter_paperless_documents(_settings(page_size=1))

    first = next(documents)
    assert first.session_id == "42"
    assert len(processes) == 1
    assert processes[0].wait_calls == 1
    assert processes[0].stdout.closed is True
    assert processes[0].stderr.closed is True

    second = next(documents)
    assert second.session_id == "51"
    assert len(processes) == 2
    assert processes[1].wait_calls == 1
    with pytest.raises(StopIteration):
        next(documents)


def test_closing_after_first_buffered_document_leaves_no_remote_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    record = _record()
    process = FakeProcess(_page_output([record]))
    processes: List[FakeProcess] = []

    def fake_popen(command: List[str], **kwargs: Any) -> FakeProcess:
        processes.append(process)
        return process

    monkeypatch.setattr(paperless_source.subprocess, "Popen", fake_popen)
    documents = iter_paperless_documents(_settings())

    assert next(documents).session_id == "42"
    documents.close()

    assert len(processes) == 1
    assert process.wait_calls == 1
    assert process.killed is False
    assert process.stdout.closed is True
    assert process.stderr.closed is True


@pytest.mark.parametrize(
    "update",
    [
        {"host": "-oProxyCommand=bad"},
        {"user": "root;bad"},
        {"container": "paperless;bad"},
        {"python": "python3;bad"},
        {"instance": "paperless/bad"},
        {"database": "relative/db.sqlite3"},
        {"max_text_chars": 1},
    ],
)
def test_invalid_transport_values_are_rejected_before_process_start(
    monkeypatch: pytest.MonkeyPatch, update: Dict[str, Any]
) -> None:
    called = False

    def fake_popen(command: List[str], **kwargs: Any) -> FakeProcess:
        nonlocal called
        called = True
        return FakeProcess("")

    monkeypatch.setattr(paperless_source.subprocess, "Popen", fake_popen)
    with pytest.raises(ValueError):
        list(iter_paperless_documents(_settings(**update)))
    assert called is False


def test_paperless_source_is_opt_in_for_all_and_selectable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    document = paperless_source.Document(
        source_type="paperless",
        source_uri="paperless://test/documents/1",
        title="test",
        content="ocr",
    )
    calls: List[Dict[str, Any]] = []

    def fake_paperless(settings: Dict[str, Any]) -> List[paperless_source.Document]:
        calls.append(settings)
        return [document]

    monkeypatch.setattr("zyrial_knowledge.indexer.iter_paperless_documents", fake_paperless)
    for source_name in (
        "iter_codex_sessions", "iter_claude_sessions", "iter_opencode_sessions",
        "iter_antigravity_sessions", "iter_hermes_sessions",
    ):
        monkeypatch.setattr("zyrial_knowledge.indexer.%s" % source_name, lambda *_args: [])
    base = {"document_roots": [], "paperless": {"enabled": True}}

    assert list(iter_sources(base, "all")) == []
    assert list(iter_sources(base, "paperless")) == [document]
    base["paperless"]["sync_with_all"] = True
    assert list(iter_sources(base, "all")) == [document]
    assert len(calls) == 2


def test_remote_parser_streams_long_ocr_as_stable_parts(tmp_path: Path) -> None:
    database = tmp_path / "paperless.db"
    _create_paperless_database(database)
    records = _run_remote_parser(
        _settings(database=str(database), max_text_chars=256, max_record_bytes=4096)
    )
    document_records = [record for record in records if record.get("id") == 42]
    assert len(document_records) > 1
    assert all(record["content_truncated"] is False for record in document_records)
    assert [record["content_part"] for record in document_records] == list(
        range(1, len(document_records) + 1)
    )
    assert all(record["content_parts"] == len(document_records) for record in document_records)


def test_adapter_uses_part_uri_for_segmented_document(monkeypatch: Any) -> None:
    records = [
        _record(content="Teil eins", content_part=1, content_parts=2),
        _record(content="Teil zwei", content_part=2, content_parts=2),
    ]
    output = _page_output(records)
    monkeypatch.setattr(
        paperless_source.subprocess,
        "Popen",
        lambda *_args, **_kwargs: FakeProcess(output),
    )
    documents = list(iter_paperless_documents(_settings()))
    assert [document.source_uri for document in documents] == [
        "paperless://198.51.100.112/documents/42/parts/1",
        "paperless://198.51.100.112/documents/42/parts/2",
    ]
    assert [document.metadata["content_part"] for document in documents] == [1, 2]

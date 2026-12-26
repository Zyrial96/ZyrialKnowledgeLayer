import json
import secrets
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import docx
import pytest

from zyrial_knowledge import cli, mcp_server
from zyrial_knowledge.config import load_config
from zyrial_knowledge.indexer import sync
from zyrial_knowledge.profile import init_example, search, status
from zyrial_knowledge.store import KnowledgeStore


def call(name, **args):
    return mcp_server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                              "params": {"name": name, "arguments": args}})["result"]


def test_restricted_reader_sees_only_granted_sources_before_limit(tmp_path, monkeypatch, capsys):
    path = init_example(tmp_path / "demo")
    root = path.parent
    (root / "attachments").mkdir()
    (root / "attachments/offen.txt").write_text("Signalfarbe als Suchbegriff " + "Zusatz " * 120)
    for i in range(60):
        (root / f"documents/privat-{i}.txt").write_text("Signalfarbe Sperrbestand")
    config = load_config(path)
    assert sync(config)["documents_seen"] == 64
    reader = root / "reader.json"
    raw = json.loads(path.read_text())
    reader.write_text(json.dumps({**raw, "allowed_sources": ["anhang"]}))
    restricted = load_config(reader)
    monkeypatch.setattr(mcp_server, "DEFAULT_CONFIG_PATH", reader)
    with pytest.raises(PermissionError):
        sync(restricted)
    for name in ("knowledge_verify", "knowledge_stats", "knowledge_health"):
        answer = call(name)
        data = answer["structuredContent"]["result"]
        assert data["sources"] == [{"name": "anhang", "state": "ok", "documents": 1}]
        assert not any(term in json.dumps(answer) for term in ("lokal", "codex", "privat-", "64", "database"))
    hit = call("knowledge_search", query="Signalfarbe", source_type="document", limit=1)
    assert hit["structuredContent"]["result"][0]["title"] == "offen"
    assert "Sperrbestand" not in json.dumps(hit)
    for query in ("Sperrbestand", "Antennenbuchse", "Kräuterspirale"):
        response = call("knowledge_search", query=query, allowed_sources=["lokal", "codex"])
        assert response["structuredContent"]["result"] == []
    with patch("sys.argv", ["zyrial-knowledge", "--config", str(reader), "search", "Sperrbestand"]):
        cli.main()
    assert json.loads(capsys.readouterr().out)["results"] == []
    with patch("socket.socket.connect", side_effect=AssertionError):
        assert call("knowledge_search", query="Sperrbestand", search_mode="hybrid")["isError"]
    reader.write_text(json.dumps({**raw, "allowed_sources": []}))
    assert call("knowledge_search", query="Signalfarbe")["structuredContent"]["result"] == []
    for invalid in (["fremd"], None, "lokal"):
        reader.write_text(json.dumps({**raw, "allowed_sources": invalid}))
        assert call("knowledge_search", query="Signalfarbe")["isError"]
    reader.write_text(json.dumps({**raw, "excluded": ["attachments"], "allowed_sources": ["anhang"]}))
    assert call("knowledge_search", query="Signalfarbe")["isError"]
    with closing(KnowledgeStore(Path(config["database"]), 0, read_only=True)) as store:
        assert store.stats()["documents"] == 64
        assert status(store, load_config(reader))["error"] == "resync_required"


def test_canaries_absent_from_document_attachment_preview_storage_and_diagnostics(tmp_path, monkeypatch, capsys):
    path = init_example(tmp_path / "demo")
    monkeypatch.setattr(mcp_server, "DEFAULT_CONFIG_PATH", path)
    root = path.parent
    (root / "attachments").mkdir()
    markers = [secrets.token_hex(18) for _ in range(7)]
    (root / "vault/kanal.md").write_text(f"Kanalnotiz passwort={markers[0]}")
    (root / "documents" / ("api_key=" + markers[1] + ".txt")).write_text(
        "Kanalpapier " + json.dumps({"client_secret": markers[2]})
    )
    document = docx.Document()
    document.add_paragraph(f'Kanalanhang access_token="{markers[3]}"')
    document.save(root / "attachments/test.docx")
    (root / "sessions/archived/transkript.jsonl").write_text(json.dumps({
        "type": "event_msg", "payload": {"type": "agent_message",
                                         "message": f"Kanalsitzung Authorization: Bearer {markers[4]}"}
    }))
    config = load_config(path)
    report = sync(config)
    answers = [report]
    for term in ("Kanalnotiz", "Kanalpapier", "Kanalanhang", "Kanalsitzung"):
        response = call("knowledge_search", query=term)
        item = response["structuredContent"]["result"][0]
        assert "[REDACTED" in item["preview"] and "[REDACTED" in item["content"]
        answers.append(response)
    for name in ("knowledge_health", "knowledge_verify", "knowledge_stats"):
        answers.append(call(name))
    answers.append(call("knowledge_search", query="Kanalnotiz", limit=markers[5]))
    with patch("sys.argv", ["zyrial-knowledge", "--config", str(path), "search", "pwd=" + markers[6]]):
        cli.main()
    with patch("zyrial_knowledge.profile.extract_file", side_effect=OSError(markers[6])):
        failure = sync(config)
    assert failure["errors"]
    answers.append(failure)
    captured = capsys.readouterr()
    output = json.dumps(answers) + captured.out + captured.err
    block = Path(config["database"]).read_bytes()
    for marker in markers:
        assert marker not in output and marker.encode() not in block

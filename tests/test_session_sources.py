import json
import sqlite3
from pathlib import Path

from zyrial_knowledge.session_sources import iter_codex_sessions
from zyrial_knowledge.session_sources import iter_antigravity_sessions


def test_codex_parser_keeps_only_user_and_assistant_messages(tmp_path: Path) -> None:
    path = tmp_path / "session.jsonl"
    records = [
        {"type": "session_meta", "payload": {"id": "abc", "cwd": "/tmp/project"}},
        {
            "type": "response_item",
            "payload": {"type": "message", "role": "user", "content": [{"type": "text", "text": "Frage"}]},
        },
        {
            "type": "response_item",
            "payload": {"type": "function_call_output", "output": "SECRET"},
        },
        {
            "type": "response_item",
            "payload": {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "Antwort"}]},
        },
    ]
    path.write_text("\n".join(json.dumps(record) for record in records), encoding="utf-8")
    documents = list(iter_codex_sessions(str(tmp_path)))
    assert len(documents) == 1
    assert "Frage" in documents[0].content
    assert "Antwort" in documents[0].content
    assert "SECRET" not in documents[0].content


def test_antigravity_parser_excludes_step_payload(tmp_path: Path) -> None:
    root = tmp_path / "antigravity"
    conversations = root / "conversations"
    conversations.mkdir(parents=True)
    database = conversations / "session.db"
    connection = sqlite3.connect(str(database))
    connection.execute(
        "CREATE TABLE steps (idx INTEGER, task_details BLOB, render_info BLOB, step_payload BLOB)"
    )
    connection.execute(
        "INSERT INTO steps VALUES (1, ?, ?, ?)",
        (
            b"Visible user task with enough printable characters",
            b"Visible assistant result with enough printable characters",
            b"SECRET_TOOL_OUTPUT_SHOULD_NEVER_BE_INDEXED_123456789",
        ),
    )
    connection.commit()
    connection.close()
    documents = list(iter_antigravity_sessions([str(root)]))
    assert len(documents) == 1
    assert "Visible user task" in documents[0].content
    assert "Visible assistant result" in documents[0].content
    assert "SECRET_TOOL_OUTPUT" not in documents[0].content

import json
import os
import re
import sqlite3
import subprocess
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

from .models import Document


def _text_from_content(content: Any) -> str:
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return ""
    values = []
    for item in content:
        if isinstance(item, str):
            values.append(item)
        elif isinstance(item, dict) and item.get("type") in ("text", "input_text", "output_text"):
            value = item.get("text") or item.get("content")
            if isinstance(value, str):
                values.append(value)
    return "\n".join(values)


def _transcript(messages: Iterable[Tuple[str, str]]) -> str:
    blocks = []
    for role, content in messages:
        value = content.strip()
        if value:
            blocks.append("[%s]\n%s" % (role.upper(), value))
    return "\n\n".join(blocks)


def _session_files(root: Path, strict: bool) -> Iterator[Path]:
    if not strict:
        yield from sorted(root.rglob("*.jsonl"))
        return

    def fail(error: OSError) -> None:
        raise error

    for folder, children, files in os.walk(root, onerror=fail):
        children[:] = sorted(value for value in children if not value.startswith("."))
        for name in sorted(files):
            if name.endswith(".jsonl"):
                yield Path(folder) / name


def iter_codex_sessions(
    root_value: str, *, excluded=(), max_bytes: int = 0, strict: bool = False
) -> Iterator[Document]:
    if not root_value:
        return
    root = Path(root_value).expanduser()
    if not root.exists():
        return
    for path in _session_files(root, strict):
        if strict and (path.resolve() != path or not path.is_file()
                       or any(path.is_relative_to(value) for value in excluded)
                       or any(part.startswith(".") for part in path.relative_to(root).parts)
                       or (max_bytes and path.stat().st_size > max_bytes)):
            continue
        messages: List[Tuple[str, str]] = []
        fallback: List[Tuple[str, str]] = []
        session_id = path.stem
        title = path.stem
        cwd = ""
        started_at: Optional[float] = None
        try:
            with path.open("r", encoding="utf-8", errors="ignore") as handle:
                for line in handle:
                    try:
                        item = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    payload = item.get("payload") or {}
                    if item.get("type") == "session_meta":
                        session_id = str(payload.get("id") or session_id)
                        cwd = str(payload.get("cwd") or "")
                        continue
                    if item.get("type") == "response_item" and payload.get("type") == "message":
                        role = payload.get("role")
                        if role in ("user", "assistant"):
                            messages.append((role, _text_from_content(payload.get("content"))))
                    elif item.get("type") == "event_msg":
                        event_type = payload.get("type")
                        if event_type in ("user_message", "agent_message"):
                            role = "user" if event_type == "user_message" else "assistant"
                            fallback.append((role, str(payload.get("message") or "")))
            content = _transcript(messages or fallback)
            if not content:
                continue
            stat = path.stat()
            yield Document(
                source_type="session_codex",
                source_uri=str(path.resolve()),
                title=title,
                content=content,
                project=cwd,
                session_id=session_id,
                created_at=started_at or (getattr(stat, "st_birthtime", None) if strict else stat.st_ctime),
                modified_at=stat.st_mtime,
                metadata={"platform": "codex", "message_count": len(messages or fallback)},
            )
        except OSError:
            if strict:
                raise
            continue


def iter_claude_sessions(root_value: str) -> Iterator[Document]:
    root = Path(root_value).expanduser()
    if not root.exists():
        return
    for path in root.rglob("*.jsonl"):
        messages: List[Tuple[str, str]] = []
        session_id = path.stem
        cwd = ""
        try:
            with path.open("r", encoding="utf-8", errors="ignore") as handle:
                for line in handle:
                    try:
                        item = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    role = item.get("type")
                    message = item.get("message") or {}
                    if role not in ("user", "assistant"):
                        role = message.get("role")
                    if role not in ("user", "assistant"):
                        continue
                    text = _text_from_content(message.get("content", item.get("content")))
                    if text:
                        messages.append((role, text))
                    session_id = str(item.get("sessionId") or session_id)
                    cwd = str(item.get("cwd") or cwd)
            content = _transcript(messages)
            if not content:
                continue
            stat = path.stat()
            yield Document(
                source_type="session_claude",
                source_uri=str(path.resolve()),
                title=path.stem,
                content=content,
                project=cwd,
                session_id=session_id,
                created_at=stat.st_ctime,
                modified_at=stat.st_mtime,
                metadata={"platform": "claude", "message_count": len(messages)},
            )
        except OSError:
            continue


def iter_opencode_sessions(database_value: str) -> Iterator[Document]:
    database = Path(database_value).expanduser()
    if not database.exists():
        return
    connection = sqlite3.connect("file:%s?mode=ro" % database, uri=True)
    try:
        sessions = connection.execute(
            "SELECT id, title, directory, time_created, time_updated FROM session"
        ).fetchall()
        for session_id, title, directory, created, updated in sessions:
            rows = connection.execute(
                """
                SELECT m.data, p.data
                FROM message m
                JOIN part p ON p.message_id = m.id
                WHERE m.session_id = ?
                  AND json_extract(p.data, '$.type') = 'text'
                ORDER BY p.time_created, p.id
                """,
                (session_id,),
            ).fetchall()
            messages = []
            for message_json, part_json in rows:
                try:
                    message_data = json.loads(message_json)
                    part_data = json.loads(part_json)
                except json.JSONDecodeError:
                    continue
                role = message_data.get("role")
                text = part_data.get("text")
                if role in ("user", "assistant") and isinstance(text, str):
                    messages.append((role, text))
            content = _transcript(messages)
            if not content:
                continue
            yield Document(
                source_type="session_opencode",
                source_uri="%s#%s" % (database.resolve(), session_id),
                title=title or session_id,
                content=content,
                project=directory or "",
                session_id=session_id,
                created_at=(created or 0) / 1000.0,
                modified_at=(updated or 0) / 1000.0,
                metadata={"platform": "opencode", "message_count": len(messages)},
            )
    finally:
        connection.close()


def _printable_blob_text(blob: Optional[bytes]) -> List[str]:
    if not blob:
        return []
    value = blob.decode("utf-8", errors="ignore")
    parts = re.split(r"[\x00-\x08\x0b\x0c\x0e-\x1f]+", value)
    output = []
    for part in parts:
        cleaned = re.sub(r"\s+", " ", part).strip()
        if len(cleaned) < 30:
            continue
        printable = sum(1 for character in cleaned if character.isprintable())
        if printable / float(max(len(cleaned), 1)) < 0.9:
            continue
        if re.fullmatch(r"[A-Za-z0-9+/=]{80,}", cleaned):
            continue
        output.append(cleaned)
    return output


def iter_antigravity_sessions(roots: Iterable[str]) -> Iterator[Document]:
    for root_value in roots:
        root = Path(root_value).expanduser()
        conversation_root = root / "conversations"
        brain_root = root / "brain"
        if conversation_root.exists():
            for database in conversation_root.glob("*.db"):
                connection = sqlite3.connect("file:%s?mode=ro" % database, uri=True)
                try:
                    rows = connection.execute(
                        "SELECT idx, task_details, render_info FROM steps ORDER BY idx"
                    ).fetchall()
                    values = []
                    for _index, task_details, render_info in rows:
                        # step_payload intentionally stays excluded: it contains tool
                        # invocations, outputs, and internal execution records rather
                        # than a trustworthy user/assistant transcript.
                        for blob in (task_details, render_info):
                            values.extend(_printable_blob_text(blob))
                    unique_values = list(dict.fromkeys(values))
                    content = "\n\n".join(unique_values)
                    if content:
                        stat = database.stat()
                        yield Document(
                            source_type="session_antigravity",
                            source_uri=str(database.resolve()),
                            title="Antigravity %s" % database.stem,
                            content=content,
                            session_id=database.stem,
                            created_at=stat.st_ctime,
                            modified_at=stat.st_mtime,
                            metadata={
                                "platform": "antigravity",
                                "step_count": len(rows),
                                "excluded_fields": ["step_payload", "metadata", "permissions"],
                            },
                        )
                except sqlite3.DatabaseError:
                    pass
                finally:
                    connection.close()
        if brain_root.exists():
            for path in brain_root.rglob("*.md"):
                try:
                    content = path.read_text(encoding="utf-8", errors="ignore")
                    if not content.strip():
                        continue
                    stat = path.stat()
                    session_id = path.relative_to(brain_root).parts[0]
                    yield Document(
                        source_type="session_antigravity_artifact",
                        source_uri=str(path.resolve()),
                        title=path.stem,
                        content=content,
                        session_id=session_id,
                        created_at=stat.st_ctime,
                        modified_at=stat.st_mtime,
                        metadata={"platform": "antigravity", "artifact": True},
                    )
                except OSError:
                    continue


def _tailscale_host(host_name: str) -> Optional[str]:
    try:
        output = subprocess.check_output(["tailscale", "status", "--json"], text=True, timeout=15)
        status = json.loads(output)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return None
    for peer in (status.get("Peer") or {}).values():
        if str(peer.get("HostName") or "").lower() == host_name.lower() and peer.get("Online"):
            addresses = peer.get("TailscaleIPs") or []
            if addresses:
                return str(addresses[0])
    return None


def iter_hermes_sessions(settings: Dict[str, Any]) -> Iterator[Document]:
    host = _tailscale_host(str(settings.get("host_name", "openclaw")))
    if not host:
        return
    user = str(settings.get("user", "openclaw"))
    command = str(settings.get("command", "/home/openclaw/.local/bin/hermes"))
    process = subprocess.Popen(
        [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            "%s@%s" % (user, host),
            command,
            "sessions",
            "export",
            "--format",
            "jsonl",
            "--redact",
            "--yes",
            "-",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    if process.stdout is None:
        return
    try:
        for line in process.stdout:
            try:
                session = json.loads(line)
            except json.JSONDecodeError:
                continue
            messages = []
            for message in session.get("messages") or []:
                role = message.get("role")
                content = message.get("content")
                if role in ("user", "assistant") and isinstance(content, str):
                    messages.append((role, content))
            content = _transcript(messages)
            if not content:
                continue
            session_id = str(session.get("id") or "")
            yield Document(
                source_type="session_hermes",
                source_uri="hermes://%s/%s" % (host, session_id),
                title=str(session.get("title") or session.get("display_name") or session_id),
                content=content,
                project=str(session.get("cwd") or session.get("git_repo_root") or ""),
                session_id=session_id,
                created_at=session.get("started_at"),
                modified_at=session.get("last_active") or session.get("ended_at"),
                metadata={
                    "platform": "hermes",
                    "source": session.get("source"),
                    "message_count": len(messages),
                },
            )
    finally:
        process.stdout.close()
        process.wait(timeout=30)

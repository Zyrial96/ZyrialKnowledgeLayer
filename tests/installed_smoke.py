"""Exercise the installed commands in an isolated HOME. Use only a fresh test directory."""

import json
import os
import subprocess
import sys
from pathlib import Path


def run(cli, *args, expected=0):
    result = subprocess.run([cli, *args], check=False, capture_output=True, timeout=30, text=True)
    if result.returncode != expected:
        raise AssertionError((args[0], result.returncode))
    return json.loads(result.stdout)


def probe(bin_dir: Path, root: Path) -> None:
    cli = bin_dir / "zyrial-knowledge"
    server = bin_dir / "zyrial-knowledge-mcp"
    health = run(cli, "health")
    assert health["ok"] and health["last_success"]
    previous = health["last_success"]
    assert run(cli, "sync")["documents_skipped"] == 3
    assert run(cli, "health")["schema"] == 2
    statements = [
        ("initialize", {"protocolVersion": "2025-03-26", "capabilities": {},
                        "clientInfo": {"name": "profilprobe", "version": "1"}}),
        ("notifications/initialized", {}),
        ("tools/list", {}),
        ("tools/call", {"name": "knowledge_search", "arguments": {
            "query": "Antennenbuchse", "search_mode": "fulltext"}}),
        ("tools/call", {"name": "knowledge_health", "arguments": {}}),
    ]
    rows = []
    for index, (method, params) in enumerate(statements):
        msg = {"jsonrpc": "2.0", "method": method, "params": params}
        if not method.startswith("notifications/"):
            msg["id"] = index
        rows.append(json.dumps(msg))
    process = subprocess.run([server], input="\n".join(rows) + "\n", capture_output=True,
                             timeout=30, check=True, text=True)
    messages = [json.loads(row) for row in process.stdout.splitlines()]
    assert [row["id"] for row in messages] == [0, 2, 3, 4]
    init, tools, hits, report = [row["result"] for row in messages]
    assert init["serverInfo"]["version"] == "1.1.0"
    assert {tool["name"] for tool in tools["tools"]} == {
        "knowledge_stats", "knowledge_health", "knowledge_search", "knowledge_verify"
    }
    assert hits["structuredContent"]["result"][0]["citation"]["session_id"] == "demo-radio"
    state = report["structuredContent"]["result"]
    assert state["last_success"] >= previous and state["ok"] and not state["embedding"]["enabled"]
    assert not (root / "offline").exists()
    (root / "documents").rename(root / "offline")
    try:
        assert run(cli, "sync", expected=1)["errors"]
        error = run(cli, "health")
        assert not error["ok"] and error["last_success"] == state["last_success"]
        assert error["last_failure"]["sources"][1]["error"] == "FileNotFoundError"
        assert run(cli, "search", "Beleuchtungsprobe")["results"]
    finally:
        (root / "offline").rename(root / "documents")
    assert run(cli, "rebuild")["integrity"]["ok"]
    assert run(cli, "health")["last_failure"] is None
    backup = root.parent / "test-backup"
    assert run(cli, "backup", backup)["ok"]
    (root / "state/index.sqlite").rename(root.parent / "test-original.sqlite")
    assert run(cli, "restore", backup)["ok"]
    assert run(cli, "search", "Antennenbuchse")["results"][0]["project"] == "Radio"
    print("PASS", "uid", os.getuid(), "stdio", len(tools["tools"]), "tools, schema 2, offline FTS, "
          "last_success, source failure, rebuild, backup, restore")


if __name__ == "__main__":
    # Never operate on a real profile, even if the script is run manually.
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        # macOS returns /var/... while the owner-only backup requires a physical path.
        home = Path(tmp).resolve(strict=True)
        os.environ["HOME"] = str(home)
        os.environ.pop("PYTHONPATH", None)
        root = home / ".config/zyrial-knowledge"
        initial_bin = Path(sys.argv[1]).absolute()
        next_bin = Path(sys.argv[2]).absolute()
        run(initial_bin / "zyrial-knowledge", "init-example", root)
        assert run(initial_bin / "zyrial-knowledge", "sync")["documents_seen"] == 3
        assert run(next_bin / "zyrial-knowledge", "health")["schema"] == 1
        probe(next_bin, root)

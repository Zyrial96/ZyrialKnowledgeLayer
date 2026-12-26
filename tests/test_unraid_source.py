import io
import json
from typing import Any, Dict, List

import pytest

from zyrial_knowledge import unraid_source
from zyrial_knowledge.unraid_source import (
    _inventory_document,
    _remote_program,
    iter_unraid_inventory,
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

    def wait(self, timeout: Any = None) -> int:
        return self.return_code

    def kill(self) -> None:
        self.killed = True


def _settings(**updates: Any) -> Dict[str, Any]:
    value: Dict[str, Any] = {
        "host": "198.51.100.112",
        "user": "root",
        "instance": "tower",
        "shell": "/usr/bin/bash",
    }
    value.update(updates)
    return value


def _record(**updates: Any) -> Dict[str, Any]:
    value: Dict[str, Any] = {
        "kind": "unraid_inventory",
        "observed_at": "2026-07-25T10:00:00+00:00",
        "host": {
            "hostname": "Tower",
            "system": "Linux",
            "release": "6.18.33-Unraid",
            "machine": "x86_64",
        },
        "uptime": "up 2 weeks, 1 day",
        "memory": {
            "total_bytes": 1000,
            "used_bytes": 400,
            "available_bytes": 600,
        },
        "storage": [
            {
                "device": "/dev/md1p1",
                "total_bytes": 10000,
                "used_bytes": 4000,
                "available_bytes": 6000,
                "used_percent": "40%",
                "mountpoint": "/mnt/disk1",
            }
        ],
        "shares": ["business", "private"],
        "containers": [
            {
                "name": "paperless-ngx",
                "image": "ghcr.io/paperless-ngx/paperless-ngx:latest",
                "status": "Up 2 days (healthy)",
                "ports": "0.0.0.0:8000->8000/tcp",
            }
        ],
        "availability": {"docker": True},
        "truncated": {"storage": False, "shares": False, "containers": False},
    }
    value.update(updates)
    return value


def test_adapter_uses_fixed_read_only_ssh_stream_and_stable_uri(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    output = (
        "not-json\n"
        + json.dumps(_record())
        + "\n"
        + json.dumps({"_complete": True})
        + "\n"
    )
    commands: List[List[str]] = []
    processes: List[FakeProcess] = []

    def fake_popen(command: List[str], **kwargs: Any) -> FakeProcess:
        commands.append(command)
        process = FakeProcess(output)
        processes.append(process)
        return process

    monkeypatch.setattr(unraid_source.subprocess, "Popen", fake_popen)
    settings = _settings(connect_timeout=12, password="must-not-be-sent")
    first = list(iter_unraid_inventory(settings))
    second = list(iter_unraid_inventory(settings))

    assert len(first) == 1
    assert first[0].source_type == "unraid_inventory"
    assert first[0].source_uri == "unraid://tower/inventory"
    assert first[0].source_uri == second[0].source_uri
    assert first[0].project == "unraid"
    assert first[0].session_id == "tower"
    assert first[0].metadata["container_count"] == 1
    assert first[0].metadata["share_count"] == 2
    assert first[0].metadata["collection_policy"] == {
        "file_contents": False,
        "docker_environment": False,
        "docker_labels": False,
        "docker_logs": False,
    }

    assert commands[0] == [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "ConnectTimeout=12",
        "--",
        "root@198.51.100.112",
        "/usr/bin/bash",
        "-s",
    ]
    assert "must-not-be-sent" not in " ".join(commands[0])
    assert "must-not-be-sent" not in processes[0].stdin.value
    assert processes[0].stdin.closed is True


def test_inventory_ignores_unknown_env_labels_logs_and_file_content() -> None:
    secret = "synthetic_test_value_1"
    record = _record(
        containers=[
            {
                "name": "service",
                "image": "image:latest",
                "status": "Up",
                "ports": "8080/tcp",
                "environment": ["PASSWORD=%s" % secret],
                "labels": {"token": secret},
                "logs": secret,
            }
        ],
        file_content=secret,
    )

    document = _inventory_document("tower", record)
    serialized = json.dumps(
        {
            "title": document.title,
            "content": document.content,
            "metadata": document.metadata,
        }
    )
    assert secret not in serialized
    assert "PASSWORD=" not in serialized
    assert '"token":' not in serialized
    assert '"logs":' not in serialized
    assert '"file_content":' not in serialized


def test_inventory_redacts_secrets_in_all_allowed_text_fields() -> None:
    secret = "synthetic_test_value_1"
    record = _record(
        host={
            "hostname": "api_key=%s" % secret,
            "system": "Linux",
            "release": "6.18",
            "machine": "x86_64",
        },
        shares=["password=%s" % secret],
        containers=[
            {
                "name": "token=%s" % secret,
                "image": "image:latest",
                "status": "Up",
                "ports": "8080/tcp",
            }
        ],
    )

    document = _inventory_document("tower", record)
    serialized = json.dumps(
        {
            "title": document.title,
            "content": document.content,
            "metadata": document.metadata,
        }
    )
    assert secret not in serialized
    assert "[REDACTED_SECRET]" in serialized


def test_remote_program_collects_no_sensitive_docker_or_file_content_fields() -> None:
    program = _remote_program(_settings())
    assert "docker ps --all --no-trunc" in program
    assert "--format '{{json .}}'" in program
    assert "docker inspect" not in program
    assert "docker logs" not in program
    assert ".Env" not in program
    assert ".Labels" not in program
    assert "find /mnt/user" in program
    assert "-mindepth 1 -maxdepth 1 -type d" in program
    assert "cat " not in program
    assert "docker exec" not in program


def test_adapter_fails_soft_before_first_record_and_closed_after_partial(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        unraid_source.subprocess,
        "Popen",
        lambda command, **kwargs: FakeProcess(
            json.dumps({"_fatal": "unraid_inventory_failed"}) + "\n",
            error="api_key=synthetic_test_value_1",
            return_code=3,
        ),
    )
    assert list(iter_unraid_inventory(_settings())) == []

    partial = json.dumps(_record()) + "\n"
    monkeypatch.setattr(
        unraid_source.subprocess,
        "Popen",
        lambda command, **kwargs: FakeProcess(partial, return_code=255),
    )
    with pytest.raises(RuntimeError, match="failed"):
        list(iter_unraid_inventory(_settings()))


@pytest.mark.parametrize(
    "update",
    [
        {"host": "-oProxyCommand=bad"},
        {"user": "root;bad"},
        {"shell": "/bin/sh"},
        {"instance": "tower/bad"},
        {"max_record_bytes": 1},
        {"max_containers": 0},
        {"command_timeout": 0},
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

    monkeypatch.setattr(unraid_source.subprocess, "Popen", fake_popen)
    with pytest.raises(ValueError):
        list(iter_unraid_inventory(_settings(**update)))
    assert called is False

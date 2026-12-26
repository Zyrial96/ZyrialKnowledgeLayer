"""Read-only, redacted inventory source for an Unraid host.

The adapter sends a fixed Python standard-library program over SSH.  The
remote program only invokes read-only inventory commands and lists the
top-level user-share directories.  It never requests Docker environment
variables, labels, inspect output, container logs, or file contents.
"""

import datetime
import json
import re
import subprocess
from typing import Any, Dict, Iterator, List, Optional
from urllib.parse import quote

from .models import Document
from .redact import redact_secrets


SAFE_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$")
SAFE_USER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SAFE_INSTANCE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$")
SAFE_SHELLS = {"bash", "/bin/bash", "/usr/bin/bash"}
GENERIC_SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b(token|secret|credential)\b"
    r"(\s*[=:]\s*|\s+)(?!\[REDACT)([^\s,;\"']{6,})"
)


REMOTE_UNRAID_PROGRAM = r'''set -u
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export LANG=C
export LC_ALL=C

MAX_RECORD_BYTES=__MAX_RECORD_BYTES__
MAX_STORAGE=__MAX_STORAGE__
MAX_SHARES=__MAX_SHARES__
MAX_CONTAINERS=__MAX_CONTAINERS__
MAX_FIELD_CHARS=__MAX_FIELD_CHARS__
COMMAND_TIMEOUT=__COMMAND_TIMEOUT__

if ! command -v jq >/dev/null 2>&1; then
    printf '%s\n' '{"_fatal":"jq_unavailable"}'
    exit 3
fi

hostname_value=$(hostname 2>/dev/null | head -c 512 || true)
system_value=$(uname -s 2>/dev/null | head -c 128 || true)
release_value=$(uname -r 2>/dev/null | head -c 256 || true)
machine_value=$(uname -m 2>/dev/null | head -c 128 || true)
uptime_value=$(uptime -p 2>/dev/null | head -c 512 || true)
observed_at=$(date -u '+%Y-%m-%dT%H:%M:%SZ')

memory_fields=$(timeout "$COMMAND_TIMEOUT" free -b 2>/dev/null \
    | awk '$1 == "Mem:" {print $2, $3, $7; exit}')
set -- $memory_fields
memory_total=${1:-0}
memory_used=${2:-0}
memory_available=${3:-0}
case "$memory_total:$memory_used:$memory_available" in
    *[!0-9:]*|'') memory_total=0; memory_used=0; memory_available=0 ;;
esac
memory_json=$(jq -cn \
    --argjson total "$memory_total" \
    --argjson used "$memory_used" \
    --argjson available "$memory_available" \
    '{total_bytes:$total,used_bytes:$used,available_bytes:$available}')

storage_rows=$(timeout "$COMMAND_TIMEOUT" df -B1 -P \
    -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null \
    | awk 'NR > 1 {print}' || true)
storage_count=$(printf '%s\n' "$storage_rows" | awk 'NF {count++} END {print count+0}')
storage_json=$(printf '%s\n' "$storage_rows" \
    | head -n "$MAX_STORAGE" \
    | awk 'BEGIN {OFS="\t"} NF >= 6 {print $1,$2,$3,$4,$5,$6}' \
    | jq -Rsc --argjson limit "$MAX_FIELD_CHARS" '
        split("\n")
        | map(
            select(length > 0)
            | split("\t")
            | {
                device: (.[0][0:$limit]),
                total_bytes: (.[1] | tonumber),
                used_bytes: (.[2] | tonumber),
                available_bytes: (.[3] | tonumber),
                used_percent: (.[4][0:16]),
                mountpoint: (.[5][0:$limit])
            }
        )')

share_rows=$(timeout "$COMMAND_TIMEOUT" find /mnt/user \
    -mindepth 1 -maxdepth 1 -type d \
    -printf '%f\n' 2>/dev/null | sort -f -u || true)
share_count=$(printf '%s\n' "$share_rows" | awk 'NF {count++} END {print count+0}')
shares_json=$(printf '%s\n' "$share_rows" \
    | head -n "$MAX_SHARES" \
    | jq -Rsc --argjson limit "$MAX_FIELD_CHARS" '
        split("\n")
        | map(select(length > 0) | .[0:$limit])
        | unique
        | sort_by(ascii_downcase)')

docker_available=false
container_rows=""
if command -v docker >/dev/null 2>&1; then
    if container_rows=$(timeout "$COMMAND_TIMEOUT" docker ps --all --no-trunc \
        --format '{{json .}}' 2>/dev/null); then
        docker_available=true
    fi
fi
container_count=$(printf '%s\n' "$container_rows" | awk 'NF {count++} END {print count+0}')
containers_json=$(printf '%s\n' "$container_rows" \
    | head -n "$MAX_CONTAINERS" \
    | jq -cs --argjson limit "$MAX_FIELD_CHARS" '
        map(
            select(type == "object")
            | {
                name: ((.Names // "")[0:512]),
                image: ((.Image // "")[0:2048]),
                status: ((.Status // "")[0:1024]),
                ports: ((.Ports // "")[0:$limit])
            }
        )
        | sort_by([(.name | ascii_downcase), (.image | ascii_downcase)])')

storage_truncated=false
shares_truncated=false
containers_truncated=false
[ "$storage_count" -gt "$MAX_STORAGE" ] && storage_truncated=true
[ "$share_count" -gt "$MAX_SHARES" ] && shares_truncated=true
[ "$container_count" -gt "$MAX_CONTAINERS" ] && containers_truncated=true

record=$(jq -cn \
    --arg observed "$observed_at" \
    --arg hostname "$hostname_value" \
    --arg system "$system_value" \
    --arg release "$release_value" \
    --arg machine "$machine_value" \
    --arg uptime "$uptime_value" \
    --argjson memory "$memory_json" \
    --argjson storage "$storage_json" \
    --argjson shares "$shares_json" \
    --argjson containers "$containers_json" \
    --argjson docker_available "$docker_available" \
    --argjson storage_truncated "$storage_truncated" \
    --argjson shares_truncated "$shares_truncated" \
    --argjson containers_truncated "$containers_truncated" \
    '{
        kind:"unraid_inventory",
        observed_at:$observed,
        host:{
            hostname:$hostname,
            system:$system,
            release:$release,
            machine:$machine
        },
        uptime:$uptime,
        memory:$memory,
        storage:$storage,
        shares:$shares,
        containers:$containers,
        availability:{docker:$docker_available},
        truncated:{
            storage:$storage_truncated,
            shares:$shares_truncated,
            containers:$containers_truncated
        }
    }')

record_bytes=$(printf '%s\n' "$record" | wc -c | tr -d ' ')
if [ "$record_bytes" -gt "$MAX_RECORD_BYTES" ]; then
    printf '%s\n' '{"_fatal":"inventory_record_limit_exceeded"}'
    exit 4
fi
printf '%s\n' "$record"
printf '%s\n' '{"_complete":true}'
'''


def _integer(
    settings: Dict[str, Any], key: str, default: int, minimum: int, maximum: int
) -> int:
    try:
        value = int(settings.get(key, default))
    except (TypeError, ValueError):
        raise ValueError("%s must be an integer" % key)
    if value < minimum or value > maximum:
        raise ValueError("%s must be between %d and %d" % (key, minimum, maximum))
    return value


def _settings(config: Dict[str, Any]) -> Dict[str, Any]:
    value: Any = config
    if "host" not in value:
        value = config.get("unraid") or config.get("unraid_inventory") or value
    if not isinstance(value, dict):
        raise ValueError("Unraid configuration must be an object")
    return value


def _remote_program(settings: Dict[str, Any]) -> str:
    remote: Dict[str, int] = {
        "max_record_bytes": _integer(
            settings, "max_record_bytes", 8388608, 65536, 16777216
        ),
        "max_storage": _integer(settings, "max_storage", 512, 1, 10000),
        "max_shares": _integer(settings, "max_shares", 10000, 1, 100000),
        "max_containers": _integer(
            settings, "max_containers", 10000, 1, 100000
        ),
        "max_field_chars": _integer(
            settings, "max_field_chars", 4096, 64, 16384
        ),
        "command_timeout": _integer(
            settings, "command_timeout", 30, 1, 300
        ),
    }
    program = REMOTE_UNRAID_PROGRAM
    for key, value in remote.items():
        program = program.replace("__%s__" % key.upper(), str(value))
    return program


def _timestamp(value: Any) -> Optional[float]:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=datetime.timezone.utc)
        return float(parsed.timestamp())
    except (TypeError, ValueError, OverflowError):
        return None


def _redacted(value: Any) -> str:
    redacted, _count = redact_secrets(str(value or ""))
    return GENERIC_SECRET_ASSIGNMENT.sub(
        r"\1\2[REDACTED_SECRET]",
        redacted,
    )


def _safe_stderr(value: str) -> str:
    compact = re.sub(r"\s+", " ", value or "").strip()[:500]
    return _redacted(compact)


def _bytes(value: Any) -> Optional[int]:
    try:
        result = int(value)
    except (TypeError, ValueError):
        return None
    return result if result >= 0 else None


def _safe_mapping(value: Any, allowed: List[str]) -> Dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    result: Dict[str, Any] = {}
    for key in allowed:
        if key in value:
            result[key] = value[key]
    return result


def _inventory_document(instance: str, record: Dict[str, Any]) -> Document:
    host_raw = _safe_mapping(
        record.get("host"), ["hostname", "system", "release", "machine"]
    )
    host = {key: _redacted(value) for key, value in host_raw.items()}
    hostname = host.get("hostname") or instance
    observed = _redacted(record.get("observed_at"))
    uptime = _redacted(record.get("uptime"))

    memory_raw = _safe_mapping(
        record.get("memory"), ["total_bytes", "used_bytes", "available_bytes"]
    )
    memory = {
        key: numeric
        for key, value in memory_raw.items()
        for numeric in [_bytes(value)]
        if numeric is not None
    }

    storage: List[Dict[str, Any]] = []
    raw_storage = record.get("storage")
    if isinstance(raw_storage, list):
        for item in raw_storage:
            safe = _safe_mapping(
                item,
                [
                    "device",
                    "total_bytes",
                    "used_bytes",
                    "available_bytes",
                    "used_percent",
                    "mountpoint",
                ],
            )
            total = _bytes(safe.get("total_bytes"))
            used = _bytes(safe.get("used_bytes"))
            available = _bytes(safe.get("available_bytes"))
            if total is None or used is None or available is None:
                continue
            storage.append(
                {
                    "device": _redacted(safe.get("device")),
                    "total_bytes": total,
                    "used_bytes": used,
                    "available_bytes": available,
                    "used_percent": _redacted(safe.get("used_percent")),
                    "mountpoint": _redacted(safe.get("mountpoint")),
                }
            )

    shares = record.get("shares")
    safe_shares = (
        sorted(
            set(_redacted(value) for value in shares if str(value or "").strip()),
            key=str.casefold,
        )
        if isinstance(shares, list)
        else []
    )

    containers: List[Dict[str, str]] = []
    raw_containers = record.get("containers")
    if isinstance(raw_containers, list):
        for item in raw_containers:
            safe = _safe_mapping(item, ["name", "image", "status", "ports"])
            containers.append(
                {
                    "name": _redacted(safe.get("name")),
                    "image": _redacted(safe.get("image")),
                    "status": _redacted(safe.get("status")),
                    "ports": _redacted(safe.get("ports")),
                }
            )
    containers.sort(key=lambda item: (item["name"].casefold(), item["image"].casefold()))

    lines = [
        "Unraid inventory",
        "Instance: %s" % instance,
        "Hostname: %s" % hostname,
    ]
    if observed:
        lines.append("Observed: %s" % observed)
    if host.get("system"):
        lines.append(
            "System: %s %s (%s)"
            % (
                host.get("system", ""),
                host.get("release", ""),
                host.get("machine", ""),
            )
        )
    if uptime:
        lines.append("Uptime: %s" % uptime)
    if memory:
        lines.extend(
            [
                "",
                "Memory",
                "- Total bytes: %d" % memory.get("total_bytes", 0),
                "- Used bytes: %d" % memory.get("used_bytes", 0),
                "- Available bytes: %d" % memory.get("available_bytes", 0),
            ]
        )

    lines.extend(["", "Storage"])
    if storage:
        for item in storage:
            lines.append(
                "- %s on %s: %d total, %d used, %d available (%s)"
                % (
                    item["device"],
                    item["mountpoint"],
                    item["total_bytes"],
                    item["used_bytes"],
                    item["available_bytes"],
                    item["used_percent"],
                )
            )
    else:
        lines.append("- No storage inventory available")

    lines.extend(["", "User shares"])
    lines.extend(["- " + value for value in safe_shares] or ["- No shares found"])

    lines.extend(["", "Docker containers"])
    if containers:
        for item in containers:
            detail = "%s | image=%s | status=%s" % (
                item["name"],
                item["image"],
                item["status"],
            )
            if item["ports"]:
                detail += " | ports=%s" % item["ports"]
            lines.append("- " + detail)
    else:
        lines.append("- No containers found or Docker unavailable")

    availability = _safe_mapping(record.get("availability"), ["docker"])
    truncated = _safe_mapping(
        record.get("truncated"), ["storage", "shares", "containers"]
    )
    metadata = {
        "platform": "unraid",
        "instance": instance,
        "hostname": hostname,
        "observed_at": observed,
        "storage_count": len(storage),
        "share_count": len(safe_shares),
        "container_count": len(containers),
        "docker_available": bool(availability.get("docker")),
        "truncated": {
            "storage": bool(truncated.get("storage")),
            "shares": bool(truncated.get("shares")),
            "containers": bool(truncated.get("containers")),
        },
        "collection_policy": {
            "file_contents": False,
            "docker_environment": False,
            "docker_labels": False,
            "docker_logs": False,
        },
    }
    return Document(
        source_type="unraid_inventory",
        source_uri="unraid://%s/inventory" % quote(instance.casefold(), safe="-._~"),
        title="Unraid inventory: %s" % hostname,
        content="\n".join(lines),
        project="unraid",
        session_id=instance,
        created_at=_timestamp(record.get("observed_at")),
        modified_at=_timestamp(record.get("observed_at")),
        metadata=metadata,
    )


def iter_unraid_inventory(config: Dict[str, Any]) -> Iterator[Document]:
    """Yield a bounded host/share/storage/container inventory over read-only SSH."""
    settings = _settings(config)
    host = str(settings.get("host") or "")
    user = str(settings.get("user") or "")
    shell_program = str(settings.get("shell", "/usr/bin/bash"))
    instance = str(settings.get("instance") or host)
    if not SAFE_HOST.fullmatch(host):
        raise ValueError("Unraid host is missing or invalid")
    if user and not SAFE_USER.fullmatch(user):
        raise ValueError("Unraid SSH user is invalid")
    if shell_program not in SAFE_SHELLS:
        raise ValueError("Unraid shell executable is invalid")
    if not SAFE_INSTANCE.fullmatch(instance):
        raise ValueError("Unraid instance name is invalid")

    connect_timeout = _integer(settings, "connect_timeout", 10, 1, 120)
    wait_timeout = _integer(settings, "wait_timeout", 120, 1, 3600)
    max_record_bytes = _integer(
        settings, "max_record_bytes", 8388608, 65536, 16777216
    )
    remote_program = _remote_program(settings)
    fail_soft = bool(settings.get("fail_soft", True))
    destination = "%s@%s" % (user, host) if user else host
    command = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "ConnectTimeout=%d" % connect_timeout,
    ]
    if settings.get("port") is not None:
        command.extend(["-p", str(_integer(settings, "port", 22, 1, 65535))])
    command.extend(["--", destination, shell_program, "-s"])

    try:
        process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
    except OSError as error:
        if fail_soft:
            return
        raise RuntimeError(
            "Could not start Unraid connection to %s (%s)"
            % (host, error.__class__.__name__)
        )
    if process.stdin is None or process.stdout is None:
        process.kill()
        if fail_soft:
            return
        raise RuntimeError("Unraid connection did not provide streaming pipes")

    emitted = 0
    completed = False
    fatal = ""
    waited = False
    try:
        try:
            process.stdin.write(remote_program)
            process.stdin.close()
        except (BrokenPipeError, OSError) as error:
            process.kill()
            if fail_soft:
                return
            raise RuntimeError(
                "Unraid connection to %s closed during parser startup (%s)"
                % (host, error.__class__.__name__)
            )
        for line in process.stdout:
            if len(line.encode("utf-8", errors="replace")) > max_record_bytes + 1:
                fatal = "oversized_remote_record"
                continue
            try:
                record = json.loads(line)
            except (TypeError, json.JSONDecodeError):
                continue
            if not isinstance(record, dict):
                continue
            if record.get("_complete") is True:
                completed = True
                continue
            if record.get("_fatal"):
                fatal = str(record.get("_fatal"))[:100]
                continue
            if record.get("kind") != "unraid_inventory":
                continue
            yield _inventory_document(instance, record)
            emitted += 1
        process.stdout.close()
        try:
            return_code = process.wait(timeout=wait_timeout)
            waited = True
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            waited = True
            if emitted or not fail_soft:
                raise RuntimeError("Unraid connection to %s timed out" % host)
            return
        if return_code or not completed or fatal or emitted != 1:
            diagnostic = ""
            if process.stderr is not None:
                diagnostic = _safe_stderr(process.stderr.read())
            if not emitted and fail_soft:
                return
            detail = fatal or (
                "exit code %d" % return_code
                if return_code
                else "incomplete inventory stream"
            )
            raise RuntimeError(
                "Unraid connection to %s failed: %s%s"
                % (host, detail, ": " + diagnostic if diagnostic else "")
            )
    finally:
        if not process.stdout.closed:
            process.stdout.close()
        if not waited:
            process.kill()
            try:
                process.wait(timeout=5)
            except (OSError, subprocess.SubprocessError):
                pass
        if process.stderr is not None and not process.stderr.closed:
            process.stderr.close()

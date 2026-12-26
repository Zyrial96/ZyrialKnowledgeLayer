"""Read-only, privacy-filtered Home Assistant REST or MCP source."""

import datetime
import hashlib
import json
import math
import os
import re
import urllib.error
import urllib.request
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple
from urllib.parse import quote, urlsplit

from .models import Document
from .redact import redact_secrets


ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
MCP_PATH = re.compile(r"^/private_[A-Za-z0-9_-]{16,192}$")
ENTITY_ID = re.compile(r"^[a-z0-9_]+\.[a-z0-9_]+$")
SENSITIVE_CONFIG_KEYS = {
    "access_token",
    "api_key",
    "authorization",
    "mcp_path",
    "password",
    "secret",
    "secret_path",
    "token",
}
SENSITIVE_ATTRIBUTE_TERMS = (
    "access_token",
    "api_key",
    "authorization",
    "cookie",
    "credential",
    "email",
    "entity_picture",
    "gps",
    "image",
    "latitude",
    "longitude",
    "mac_address",
    "password",
    "payload",
    "phone",
    "picture",
    "private",
    "refresh_token",
    "secret",
    "ssid",
    "token",
    "username",
    "webhook",
)
DEFAULT_EXCLUDED_DOMAINS = {
    "calendar",
    "camera",
    "conversation",
    "device_tracker",
    "geo_location",
    "image",
    "input_text",
    "notify",
    "person",
    "persistent_notification",
    "todo",
    "tts",
    "zone",
}
SPECIAL_DOMAINS = ("automation", "scene", "script")
CONFIG_FIELDS = (
    "country",
    "currency",
    "language",
    "location_name",
    "safe_mode",
    "state",
    "time_zone",
    "unit_system",
    "version",
    "whitelist_external_dirs",
)


def _integer(
    settings: Dict[str, Any], key: str, default: int, minimum: int, maximum: int
) -> int:
    try:
        value = int(settings.get(key, default))
    except (TypeError, ValueError):
        raise ValueError("%s must be an integer" % key)
    if value < minimum or value > maximum:
        raise ValueError("%s is outside the permitted range" % key)
    return value


def _settings(config: Dict[str, Any]) -> Dict[str, Any]:
    value: Any = config
    if (
        "url" not in value
        and "token_env" not in value
        and "mcp_url" not in value
        and "mcp_path_env" not in value
    ):
        value = config.get("homeassistant") or value
    if not isinstance(value, dict):
        raise ValueError("Home Assistant configuration must be an object")
    if any(value.get(key) for key in SENSITIVE_CONFIG_KEYS):
        raise ValueError("Home Assistant credentials must not be stored in config")
    return value


def _base_url(value: Any) -> Optional[str]:
    if not isinstance(value, str) or not value or "\x00" in value:
        return None
    try:
        parsed = urlsplit(value)
        if parsed.scheme not in ("http", "https"):
            return None
        if not parsed.hostname or parsed.username or parsed.password:
            return None
        if parsed.query or parsed.fragment:
            return None
        parsed.port
    except ValueError:
        return None
    return value.rstrip("/")


def _instance_id(settings: Dict[str, Any], base_url: str) -> str:
    configured = str(settings.get("instance") or "")
    value = re.sub(r"[^A-Za-z0-9._-]+", "-", configured).strip(".-_")[:80]
    if value:
        return value
    hostname = str(urlsplit(base_url).hostname or "homeassistant")
    hostname = re.sub(r"[^A-Za-z0-9._-]+", "-", hostname).strip(".-_")[:50]
    fingerprint = hashlib.sha256(base_url.encode("utf-8")).hexdigest()[:12]
    return "%s-%s" % (hostname or "homeassistant", fingerprint)


def _request_json(
    base_url: str,
    endpoint: str,
    token: str,
    timeout: int,
    max_response_bytes: int,
) -> Any:
    request = urllib.request.Request(
        base_url + endpoint,
        headers={
            "Accept": "application/json",
            "Authorization": "Bearer " + token,
            "User-Agent": "zyrial-knowledge-layer/1",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status = int(getattr(response, "status", 200))
            if status < 200 or status >= 300:
                return None
            content_length = response.headers.get("Content-Length")
            if content_length is not None and int(content_length) > max_response_bytes:
                return None
            payload = response.read(max_response_bytes + 1)
    except (
        OSError,
        TypeError,
        ValueError,
        urllib.error.HTTPError,
        urllib.error.URLError,
    ):
        return None
    if len(payload) > max_response_bytes:
        return None
    try:
        return json.loads(payload.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        return None


def _mcp_request_json(
    mcp_url: str,
    payload: Dict[str, Any],
    timeout: int,
    max_response_bytes: int,
) -> Any:
    request = urllib.request.Request(
        mcp_url,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "User-Agent": "zyrial-knowledge-layer/1",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status = int(getattr(response, "status", 200))
            if status < 200 or status >= 300:
                return None
            content_length = response.headers.get("Content-Length")
            if content_length is not None and int(content_length) > max_response_bytes:
                return None
            body = response.read(max_response_bytes + 1)
    except (
        OSError,
        TypeError,
        ValueError,
        urllib.error.HTTPError,
        urllib.error.URLError,
    ):
        return None
    if len(body) > max_response_bytes:
        return None
    try:
        text = body.decode("utf-8")
    except UnicodeError:
        return None
    content_type = str(response.headers.get("Content-Type") or "")
    try:
        if "text/event-stream" not in content_type:
            return json.loads(text)
        events = [
            json.loads(line[6:])
            for line in text.splitlines()
            if line.startswith("data: ")
        ]
    except json.JSONDecodeError:
        return None
    return events[-1] if events else None


def _mcp_snapshot(
    mcp_url: str, timeout: int, max_response_bytes: int
) -> Optional[Dict[str, Any]]:
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "ha_manage_custom_tool",
            "arguments": {
                "justification": (
                    "No existing read tool returns the complete current state "
                    "inventory required for a local privacy-filtered knowledge snapshot."
                ),
                "code": (
                    'config = await api_get("/config")\n'
                    'states = await api_get("/states")\n'
                    '{"config": config, "states": states}'
                ),
            },
        },
    }
    event = _mcp_request_json(mcp_url, payload, timeout, max_response_bytes)
    if not isinstance(event, dict):
        return None
    rpc_result = event.get("result")
    if not isinstance(rpc_result, dict) or rpc_result.get("isError"):
        return None
    content = rpc_result.get("content")
    if not isinstance(content, list):
        return None
    for block in content:
        if not isinstance(block, dict) or block.get("type") != "text":
            continue
        text = block.get("text")
        if not isinstance(text, str):
            continue
        try:
            decoded = json.loads(text)
        except json.JSONDecodeError:
            continue
        if not isinstance(decoded, dict) or decoded.get("success") is not True:
            continue
        data = decoded.get("data")
        if not isinstance(data, dict):
            continue
        result = data.get("result")
        if isinstance(result, dict):
            return result
    return None


def _clean_text(value: Any, max_chars: int) -> Optional[str]:
    if not isinstance(value, str):
        return None
    cleaned = " ".join(value.replace("\x00", "").split())
    if not cleaned or len(cleaned) > max_chars:
        return None
    cleaned, _count = redact_secrets(cleaned)
    return cleaned


def _sensitive_key(key: str) -> bool:
    normalized = key.casefold().replace("-", "_").replace(" ", "_")
    return any(term in normalized for term in SENSITIVE_ATTRIBUTE_TERMS)


def _safe_value(value: Any, max_chars: int, max_items: int) -> Optional[Any]:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        return _clean_text(value, max_chars)
    if isinstance(value, list):
        if len(value) > max_items:
            return None
        items = []
        for item in value:
            safe = _safe_value(item, max_chars, max_items)
            if safe is not None:
                items.append(safe)
        return items
    if isinstance(value, dict):
        if len(value) > max_items:
            return None
        result: Dict[str, Any] = {}
        for raw_key in sorted(value):
            key = str(raw_key)
            if _sensitive_key(key):
                continue
            safe = _safe_value(value[raw_key], max_chars, max_items)
            if safe is not None:
                result[key[:80]] = safe
        return result
    return None


def _safe_attributes(
    value: Any, max_attributes: int, max_chars: int, max_items: int
) -> Dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    result: Dict[str, Any] = {}
    for raw_key in sorted(value):
        key = str(raw_key)
        if len(result) >= max_attributes:
            break
        if not key or _sensitive_key(key):
            continue
        safe = _safe_value(value[raw_key], max_chars, max_items)
        if safe is not None:
            result[key[:80]] = safe
    return result


def _timestamp(value: Any) -> Optional[float]:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=datetime.timezone.utc)
        return parsed.timestamp()
    except (OverflowError, ValueError):
        return None


def _entity_line(
    state: Dict[str, Any], max_attributes: int, max_chars: int, max_items: int
) -> Optional[str]:
    entity_id = str(state.get("entity_id") or "")
    if not ENTITY_ID.fullmatch(entity_id):
        return None
    attributes = _safe_attributes(
        state.get("attributes"), max_attributes, max_chars, max_items
    )
    friendly_name = attributes.pop("friendly_name", None)
    state_value = _clean_text(state.get("state"), max_chars) or "unknown"
    parts = [entity_id]
    if isinstance(friendly_name, str):
        parts.append(friendly_name)
    parts.append(state_value)
    if attributes:
        rendered = json.dumps(
            attributes, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        )
        rendered, _count = redact_secrets(rendered)
        parts.append(rendered)
    return " | ".join(parts)


def _document(
    instance: str,
    kind: str,
    title: str,
    lines: Sequence[str],
    states: Sequence[Dict[str, Any]],
    metadata: Dict[str, Any],
) -> Document:
    timestamps = []
    for state in states:
        timestamp = _timestamp(state.get("last_updated"))
        if timestamp is not None:
            timestamps.append(timestamp)
    content, _count = redact_secrets("\n".join(lines))
    return Document(
        source_type="homeassistant",
        source_uri="homeassistant://%s/%s" % (
            quote(instance, safe="-._"),
            quote(kind, safe="-._/"),
        ),
        title=title,
        content=content,
        project="homeassistant",
        session_id=kind,
        created_at=min(timestamps) if timestamps else None,
        modified_at=max(timestamps) if timestamps else None,
        metadata=dict(metadata, platform="homeassistant", instance=instance),
    )


def _config_document(
    config: Dict[str, Any], instance: str, max_chars: int, max_items: int
) -> Document:
    lines = ["Home Assistant configuration summary"]
    metadata: Dict[str, Any] = {"kind": "config"}
    for key in CONFIG_FIELDS:
        if key not in config:
            continue
        safe = _safe_value(config[key], max_chars, max_items)
        if safe is None:
            continue
        rendered = json.dumps(safe, ensure_ascii=False, sort_keys=True)
        lines.append("%s: %s" % (key, rendered))
        if key in ("version", "time_zone", "location_name"):
            metadata[key] = safe
    components = config.get("components")
    if isinstance(components, list):
        safe_components = sorted(
            value
            for value in (_clean_text(item, 100) for item in components[:1000])
            if value is not None
        )
        lines.append("component_count: %d" % len(components))
        lines.append(
            "components: %s"
            % ", ".join(safe_components[:min(max_items * 4, 200)])
        )
        metadata["component_count"] = len(components)
    return _document(instance, "config", "Home Assistant configuration", lines, [], metadata)


def _state_documents(
    states: List[Any],
    instance: str,
    excluded_domains: Sequence[str],
    max_entities: int,
    max_attributes: int,
    max_chars: int,
    max_items: int,
) -> List[Document]:
    grouped: Dict[str, List[Dict[str, Any]]] = {}
    excluded = set(excluded_domains)
    for value in states:
        if not isinstance(value, dict):
            continue
        entity_id = str(value.get("entity_id") or "")
        if not ENTITY_ID.fullmatch(entity_id):
            continue
        domain = entity_id.split(".", 1)[0]
        if domain in excluded:
            continue
        grouped.setdefault(domain, []).append(value)

    documents = []
    ordered_domains = list(SPECIAL_DOMAINS) + sorted(
        domain for domain in grouped if domain not in SPECIAL_DOMAINS
    )
    for domain in ordered_domains:
        domain_states = sorted(
            grouped.get(domain, []), key=lambda item: str(item.get("entity_id") or "")
        )
        if not domain_states:
            continue
        included = domain_states[:max_entities]
        label = "%s overview" % domain if domain in SPECIAL_DOMAINS else "%s states" % domain
        lines = [
            "Home Assistant %s" % label,
            "Entity count: %d" % len(domain_states),
            "Entities:",
        ]
        for state in included:
            line = _entity_line(state, max_attributes, max_chars, max_items)
            if line is not None:
                lines.append("- " + line)
        if len(domain_states) > len(included):
            lines.append(
                "- %d additional entities omitted"
                % (len(domain_states) - len(included))
            )
        documents.append(
            _document(
                instance,
                "overview/%s" % domain if domain in SPECIAL_DOMAINS else "states/%s" % domain,
                "Home Assistant %s" % label,
                lines,
                included,
                {
                    "kind": "overview" if domain in SPECIAL_DOMAINS else "states",
                    "domain": domain,
                    "entity_count": len(domain_states),
                    "entities_included": len(included),
                    "aggregated": True,
                },
            )
        )
    return documents


def iter_homeassistant(config: Dict[str, Any]) -> Iterator[Document]:
    """Yield bounded Home Assistant summaries via read-only REST or MCP GETs."""
    try:
        settings = _settings(config)
        base_url = _base_url(settings.get("url"))
        mcp_base_url = _base_url(settings.get("mcp_url"))
        token_env = str(settings.get("token_env") or "")
        mcp_path_env = str(settings.get("mcp_path_env") or "")
        if token_env and not ENV_NAME.fullmatch(token_env):
            return
        if mcp_path_env and not ENV_NAME.fullmatch(mcp_path_env):
            return
        token = os.environ.get(token_env) if token_env else None
        mcp_path = os.environ.get(mcp_path_env) if mcp_path_env else None
        mcp_url = None
        if mcp_base_url is not None and isinstance(mcp_path, str):
            normalized_path = "/" + mcp_path.lstrip("/")
            if MCP_PATH.fullmatch(normalized_path):
                mcp_url = mcp_base_url + normalized_path
        if (base_url is None or not token) and mcp_url is None:
            return
        timeout = _integer(settings, "timeout", 10, 1, 60)
        max_response_bytes = _integer(
            settings, "max_response_bytes", 16 * 1024 * 1024, 1024, 64 * 1024 * 1024
        )
        max_documents = _integer(settings, "max_documents", 64, 1, 256)
        max_entities = _integer(settings, "max_entities_per_document", 250, 1, 2000)
        max_attributes = _integer(settings, "max_attributes_per_entity", 12, 0, 50)
        max_chars = _integer(settings, "max_attribute_chars", 256, 16, 4096)
        max_items = _integer(settings, "max_attribute_items", 40, 1, 200)
        configured_excluded = settings.get("excluded_domains") or []
        if isinstance(configured_excluded, str) or not isinstance(
            configured_excluded, list
        ):
            return
        excluded_domains = sorted(
            DEFAULT_EXCLUDED_DOMAINS
            | {
                str(value).casefold()
                for value in configured_excluded
                if isinstance(value, str) and value
            }
        )
    except (TypeError, ValueError):
        return

    instance = _instance_id(settings, base_url or mcp_base_url or "http://homeassistant")
    documents: List[Document] = []
    snapshot = (
        _mcp_snapshot(mcp_url, timeout, max_response_bytes)
        if mcp_url is not None
        else None
    )
    if isinstance(snapshot, dict):
        config_payload = snapshot.get("config")
        states_payload = snapshot.get("states")
    else:
        config_payload = (
            _request_json(base_url, "/api/config", token, timeout, max_response_bytes)
            if base_url is not None and token
            else None
        )
        states_payload = (
            _request_json(base_url, "/api/states", token, timeout, max_response_bytes)
            if base_url is not None and token
            else None
        )
    if isinstance(config_payload, dict):
        documents.append(_config_document(config_payload, instance, max_chars, max_items))

    if isinstance(states_payload, list):
        documents.extend(
            _state_documents(
                states_payload,
                instance,
                excluded_domains,
                max_entities,
                max_attributes,
                max_chars,
                max_items,
            )
        )

    for document in documents[:max_documents]:
        yield document

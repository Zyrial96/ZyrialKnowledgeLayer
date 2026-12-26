import json
from typing import Any, Dict, List

from zyrial_knowledge.homeassistant_source import iter_homeassistant
from zyrial_knowledge.indexer import iter_sources
from zyrial_knowledge.models import Document


class FakeResponse:
    def __init__(
        self,
        payload: Any,
        content_type: str = "application/json",
        encode_json: bool = True,
    ) -> None:
        self.payload = (
            json.dumps(payload).encode("utf-8")
            if encode_json
            else str(payload).encode("utf-8")
        )
        self.status = 200
        self.headers: Dict[str, str] = {"Content-Type": content_type}

    def __enter__(self) -> "FakeResponse":
        return self

    def __exit__(self, *_args: Any) -> None:
        return None

    def read(self, limit: int) -> bytes:
        return self.payload[:limit]


def _settings() -> Dict[str, Any]:
    return {
        "url": "http://198.51.100.117:8123",
        "token_env": "TEST_HASS_TOKEN",
        "instance": "home",
        "max_documents": 64,
    }


def test_homeassistant_source_is_read_only_aggregated_and_sanitized(
    monkeypatch: Any,
) -> None:
    monkeypatch.setenv("TEST_HASS_TOKEN", "test-token-not-a-real-secret")
    config_payload = {
        "version": "2026.7.1",
        "location_name": "Zuhause",
        "time_zone": "Europe/Berlin",
        "components": ["automation", "sensor", "person"],
        "access_token": "must-not-appear",
    }
    states_payload = [
        {
            "entity_id": "sensor.energy_today",
            "state": "12.5",
            "last_updated": "2026-07-25T08:00:00+00:00",
            "attributes": {
                "friendly_name": "Energie heute",
                "unit_of_measurement": "kWh",
                "latitude": 50.0,
                "email": "private@example.test",
                "access_token": "must-not-appear",
            },
        },
        {
            "entity_id": "automation.nachtmodus",
            "state": "on",
            "last_updated": "2026-07-25T07:00:00+00:00",
            "attributes": {"friendly_name": "Nachtmodus", "mode": "single"},
        },
        {
            "entity_id": "person.private_person",
            "state": "home",
            "attributes": {"latitude": 50.0, "longitude": 8.0},
        },
    ]

    def fake_urlopen(request: Any, timeout: int) -> FakeResponse:
        assert request.get_method() == "GET"
        assert timeout == 10
        assert request.headers["Authorization"].startswith("Bearer ")
        if request.full_url.endswith("/api/config"):
            return FakeResponse(config_payload)
        if request.full_url.endswith("/api/states"):
            return FakeResponse(states_payload)
        raise AssertionError(request.full_url)

    monkeypatch.setattr(
        "zyrial_knowledge.homeassistant_source.urllib.request.urlopen", fake_urlopen
    )
    documents = list(iter_homeassistant(_settings()))

    assert [document.source_uri for document in documents] == [
        "homeassistant://home/config",
        "homeassistant://home/overview/automation",
        "homeassistant://home/states/sensor",
    ]
    combined = "\n".join(document.content for document in documents)
    assert "Energie heute" in combined
    assert "Nachtmodus" in combined
    assert "private_person" not in combined
    assert "private@example.test" not in combined
    assert "must-not-appear" not in combined
    assert "latitude" not in combined


def test_homeassistant_requires_environment_token_and_rejects_configured_secret(
    monkeypatch: Any,
) -> None:
    monkeypatch.delenv("TEST_HASS_TOKEN", raising=False)
    assert list(iter_homeassistant(_settings())) == []
    unsafe = _settings()
    unsafe["token"] = "configured-secret"
    assert list(iter_homeassistant(unsafe)) == []


def test_homeassistant_can_read_through_secret_path_mcp(
    monkeypatch: Any,
) -> None:
    monkeypatch.delenv("TEST_HASS_TOKEN", raising=False)
    monkeypatch.setenv(
        "TEST_HASS_MCP_PATH", "/private_synthetic_test_value_17890"
    )
    state = {
        "entity_id": "sensor.outdoor_temperature",
        "state": "20.5",
        "last_updated": "2026-07-25T08:00:00+00:00",
        "attributes": {
            "friendly_name": "Außentemperatur",
            "unit_of_measurement": "°C",
            "latitude": 50.0,
        },
    }
    custom_result = {
        "success": True,
        "data": {
            "result": {
                "config": {
                    "version": "2026.7.1",
                    "time_zone": "Europe/Berlin",
                },
                "states": [state],
            }
        },
    }
    event = {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "content": [{"type": "text", "text": json.dumps(custom_result)}],
            "isError": False,
        },
    }
    response_body = "event: message\r\ndata: %s\r\n\r\n" % json.dumps(event)

    def fake_urlopen(request: Any, timeout: int) -> FakeResponse:
        assert request.get_method() == "POST"
        assert timeout == 10
        assert request.full_url.endswith("/private_synthetic_test_value_17890")
        assert "Authorization" not in request.headers
        payload = json.loads(request.data.decode("utf-8"))
        assert payload["method"] == "tools/call"
        assert payload["params"]["name"] == "ha_manage_custom_tool"
        return FakeResponse(response_body, "text/event-stream", encode_json=False)

    monkeypatch.setattr(
        "zyrial_knowledge.homeassistant_source.urllib.request.urlopen", fake_urlopen
    )
    settings = {
        "mcp_url": "http://198.51.100.117:9583",
        "mcp_path_env": "TEST_HASS_MCP_PATH",
        "instance": "home",
    }
    documents = list(iter_homeassistant(settings))

    assert [document.source_uri for document in documents] == [
        "homeassistant://home/config",
        "homeassistant://home/states/sensor",
    ]
    combined = "\n".join(document.content for document in documents)
    assert "Außentemperatur" in combined
    assert "latitude" not in combined


def test_homeassistant_source_is_opt_in_for_all_and_selectable(
    monkeypatch: Any,
) -> None:
    document = Document(
        source_type="homeassistant",
        source_uri="homeassistant://test/config",
        title="Home Assistant",
        content="Configuration",
    )

    def fake_homeassistant(_settings: Dict[str, Any]) -> List[Document]:
        return [document]

    monkeypatch.setattr(
        "zyrial_knowledge.indexer.iter_homeassistant", fake_homeassistant
    )
    config = {
        "document_roots": [],
        "sessions": {
            "codex": "/path/does/not/exist",
            "claude": "/path/does/not/exist",
            "opencode": "/path/does/not/exist",
            "antigravity": [],
            "hermes": {"enabled": False},
        },
        "homeassistant": {"enabled": True},
    }
    assert list(iter_sources(config, "all")) == []
    assert list(iter_sources(config, "homeassistant")) == [document]
    config["homeassistant"]["sync_with_all"] = True
    assert list(iter_sources(config, "all")) == [document]

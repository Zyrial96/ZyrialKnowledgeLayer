import json
import threading
from contextlib import contextmanager
from typing import Any, Dict, Iterator, Optional, Tuple
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from zyrial_knowledge.mcp_http_server import create_server


@contextmanager
def running_server() -> Iterator[Tuple[str, str]]:
    server = create_server("127.0.0.1", 0, "/mcp")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    try:
        yield "http://{}:{}".format(host, port), "/mcp"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def post_json(
    url: str,
    payload: Dict[str, Any],
    origin: Optional[str] = None,
) -> Tuple[int, bytes, Dict[str, str]]:
    headers = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }
    if origin is not None:
        headers["Origin"] = origin
    request = Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urlopen(request, timeout=5) as response:
            return response.status, response.read(), dict(response.headers.items())
    except HTTPError as error:
        return error.code, error.read(), dict(error.headers.items())


def test_http_initialize_returns_mcp_json_response() -> None:
    with running_server() as (base_url, path):
        status, body, headers = post_json(
            base_url + path,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "test", "version": "1"},
                },
            },
        )

    payload = json.loads(body.decode("utf-8"))
    assert status == 200
    assert headers["Content-Type"].startswith("application/json")
    assert payload["id"] == 1
    assert payload["result"]["serverInfo"]["name"] == "zyrial-knowledge"
    assert payload["result"]["protocolVersion"] == "2025-03-26"


def test_http_notification_returns_accepted_without_body() -> None:
    with running_server() as (base_url, path):
        status, body, _headers = post_json(
            base_url + path,
            {
                "jsonrpc": "2.0",
                "method": "notifications/initialized",
                "params": {},
            },
        )

    assert status == 202
    assert body == b""


def test_http_tools_list_reuses_existing_tool_registry() -> None:
    with running_server() as (base_url, path):
        status, body, _headers = post_json(
            base_url + path,
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        )

    payload = json.loads(body.decode("utf-8"))
    assert status == 200
    assert [tool["name"] for tool in payload["result"]["tools"]] == [
        "knowledge_search",
        "knowledge_stats",
        "knowledge_health",
        "knowledge_verify",
    ]


def test_http_rejects_non_loopback_origin() -> None:
    with running_server() as (base_url, path):
        status, body, _headers = post_json(
            base_url + path,
            {"jsonrpc": "2.0", "id": 3, "method": "ping", "params": {}},
            origin="https://example.com",
        )

    assert status == 403
    assert json.loads(body.decode("utf-8"))["error"] == "origin_not_allowed"


def test_http_health_endpoint_is_local_and_embedding_independent() -> None:
    with running_server() as (base_url, _path):
        with urlopen(base_url + "/healthz", timeout=5) as response:
            status = response.status
            payload = json.loads(response.read().decode("utf-8"))

    assert status == 200
    assert payload == {"ok": True, "service": "zyrial-knowledge-mcp-http"}

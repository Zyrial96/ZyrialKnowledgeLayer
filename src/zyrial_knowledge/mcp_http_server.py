import argparse
import ipaddress
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

from .mcp_server import handle


MAX_REQUEST_BYTES = 1024 * 1024
LOOPBACK_NAMES = {"localhost", "127.0.0.1", "::1"}


class KnowledgeMcpHttpServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        handler_class: type,
        mcp_path: str,
    ) -> None:
        self.mcp_path = mcp_path
        super().__init__(server_address, handler_class)


class KnowledgeMcpHttpHandler(BaseHTTPRequestHandler):
    server_version = "zyrial-knowledge-mcp-http/1.0"
    sys_version = ""

    @property
    def knowledge_server(self) -> KnowledgeMcpHttpServer:
        return self.server  # type: ignore[return-value]

    def log_message(self, format_string: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _origin_allowed(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin:
            return True
        parsed = urlparse(origin)
        return parsed.hostname in LOOPBACK_NAMES

    def do_GET(self) -> None:
        if self.path == "/healthz":
            self._send_json(
                200,
                {"ok": True, "service": "zyrial-knowledge-mcp-http"},
            )
            return
        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        if self.path != self.knowledge_server.mcp_path:
            self._send_json(404, {"error": "not_found"})
            return
        if not self._origin_allowed():
            self._send_json(403, {"error": "origin_not_allowed"})
            return
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0]
        if content_type != "application/json":
            self._send_json(415, {"error": "content_type_must_be_application_json"})
            return
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": "invalid_content_length"})
            return
        if content_length <= 0 or content_length > MAX_REQUEST_BYTES:
            self._send_json(413, {"error": "request_size_invalid"})
            return
        try:
            request = json.loads(self.rfile.read(content_length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "invalid_json"})
            return
        if not isinstance(request, dict):
            self._send_json(400, {"error": "request_must_be_object"})
            return
        method = str(request.get("method") or "")
        if method.startswith("notifications/"):
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return
        self._send_json(200, handle(request))


def _validate_loopback_host(host: str) -> None:
    if host == "localhost":
        return
    try:
        address = ipaddress.ip_address(host)
    except ValueError as error:
        raise ValueError("host must be a loopback address") from error
    if not address.is_loopback:
        raise ValueError("host must be a loopback address")


def create_server(
    host: str = "127.0.0.1",
    port: int = 8766,
    mcp_path: str = "/mcp",
) -> KnowledgeMcpHttpServer:
    _validate_loopback_host(host)
    if not mcp_path.startswith("/") or "?" in mcp_path or "#" in mcp_path:
        raise ValueError("mcp_path must be an absolute URL path")
    return KnowledgeMcpHttpServer(
        (host, port),
        KnowledgeMcpHttpHandler,
        mcp_path,
    )


def main(argv: Optional[list] = None) -> None:
    parser = argparse.ArgumentParser(description="Loopback Streamable HTTP MCP server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8766)
    parser.add_argument("--path", default="/mcp")
    args = parser.parse_args(argv)
    server = create_server(args.host, args.port, args.path)
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

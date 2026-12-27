"""HTTP API server for memseal (Korean-native bi-temporal memory, pre-memory PII gate, MCP 2026-07-28, v0.2.2 receipts)."""

from __future__ import annotations

import hmac
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, Optional, Tuple

from . import __version__
from .errors import MemsealError
from .instincts import InstinctStore
from .mcp_server import MemsealMCPServer
from .store import MemsealStore


def build_manifest() -> Dict[str, Any]:
    return {
        "name": "memseal",
        "service_urn": f"urn:x-sysruna:adapter:sysruna/memseal@{__version__}",
        "version": __version__,
        "contracts_version": "0.2.2",
        "mcp_protocol_version": "2026-07-28",
        "status": "public",
        "layer": "memory",
        "repository": "https://github.com/Sysruna/memseal",
        "license": "Apache-2.0",
        "summary": "Korean-native, pre-memory PII-gated, bi-temporal hierarchical memory engine with receipt provenance and v0.2.2 revocation receipts.",
        "interfaces": ["http", "mcp"],
        "healthPath": "/health",
        "readyPath": "/ready",
        "mcpEndpoint": "/mcp",
        "authModes": ["bearer", "ufq-id", "oauth2.1"],
        "mcpTools": ["memseal_remember", "memseal_recall", "memseal_core", "memseal_forget"],
    }


class _MemsealServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        addr: Tuple[str, int],
        handler_cls,
        store: MemsealStore,
        *,
        api_token: Optional[str] = None,
        ufq_verifier: Optional[Callable[[str, str], bool]] = None,
    ):
        self.store = store
        self.instincts = InstinctStore()
        self.mcp = MemsealMCPServer(store)
        self.api_token = api_token
        self.ufq_verifier = ufq_verifier
        super().__init__(addr, handler_cls)


class MemsealHandler(BaseHTTPRequestHandler):
    server: _MemsealServer

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _base_url(self) -> str:
        proto = (self.headers.get("X-Forwarded-Proto") or "http").split(",", 1)[0].strip()
        host = (self.headers.get("Host") or "localhost").strip()
        return f"{proto}://{host}"

    def _send(self, status: int, obj: Dict[str, Any], content_type: str = "application/json; charset=utf-8", extra_headers: Optional[Dict[str, str]] = None) -> None:
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for hk, hv in (extra_headers or {}).items():
            self.send_header(hk, hv)
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> Dict[str, Any]:
        n = int(self.headers.get("Content-Length") or "0")
        if n <= 0:
            return {}
        if n > 524_288:
            raise MemsealError("Payload too large", 413, "payload_too_large", "Payload Too Large", retryable=False)
        try:
            obj = json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception as exc:
            raise MemsealError("Invalid JSON body", 400, "invalid_json", "Bad Request", retryable=False) from exc
        if not isinstance(obj, dict):
            raise MemsealError("JSON body must be an object", 400, "invalid_json", "Bad Request", retryable=False)
        return obj

    def _check_auth(self) -> None:
        ufq_id = (self.headers.get("X-UFQ-ID") or "").strip()
        ufq_sess = (self.headers.get("X-UFQ-Session") or "").strip()
        if ufq_id or ufq_sess:
            if self.server.ufq_verifier and self.server.ufq_verifier(ufq_sess, ufq_id):
                return
            raise MemsealError("Invalid UFQ-ID session", 401, "unauthorized", "Unauthorized", retryable=False)
        if self.server.api_token:
            auth = (self.headers.get("Authorization") or "").strip()
            tok = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
            if not hmac.compare_digest(tok, self.server.api_token):
                raise MemsealError("Authentication required", 401, "unauthorized", "Unauthorized", retryable=False)

    def _dispatch(self, method: str) -> None:
        path = self.path.split("?", 1)[0].rstrip("/") or "/"
        try:
            if method == "GET" and path in ("/health", "/healthz"):
                st = self.server.store.stats()
                self._send(200, {"ok": True, "service": "memseal", "version": __version__, "contractsVersion": "0.2.2", **st})
                return
            if method == "GET" and path in ("/ready", "/readyz"):
                ok = self.server.store.is_ready()
                self._send(200 if ok else 503, {"ok": ok, "ready": ok, "service": "memseal", "version": __version__})
                return
            if method == "GET" and path == "/.well-known/sysruna-service.json":
                self._send(200, build_manifest())
                return
            if method == "GET" and path == "/.well-known/oauth-protected-resource":
                self._send(200, {
                    "resource": self._base_url(),
                    "bearer_methods_supported": ["header"],
                    "scopes_supported": ["memseal:read", "memseal:write", "memseal:forget"],
                    "mcp_protocol_version": "2026-07-28",
                    "resource_documentation": "https://github.com/Sysruna/memseal",
                })
                return
            if method == "POST" and path == "/mcp":
                body = self._read_json()
                if body.get("method") != "server/discover":
                    self._check_auth()
                resp = self.server.mcp.handle_message(body)
                self._send(200, resp or {"jsonrpc": "2.0", "result": None})
                return

            self._check_auth()
            if method == "GET" and path == "/v1/memories/core":
                self._send(200, self.server.store.core_memory())
                return
            if method == "POST" and path == "/v1/memories/remember":
                b = self._read_json()
                res = self.server.store.remember(
                    content=str(b.get("content") or ""),
                    memory_type=str(b.get("memoryType") or "episodic"),
                    entities=list(b.get("entities") or []),
                    visibility=str(b.get("visibility") or "private"),
                    pinned_core=bool(b.get("pinnedCore", False)),
                    tool_receipt_id=b.get("toolReceiptId"),
                    source_type=str(b.get("sourceType") or "tool_receipt"),
                    valid_from=b.get("validFrom"),
                    valid_until=b.get("validUntil"),
                    fact_key=b.get("factKey"),
                )
                self._send(201, res)
                return
            if method == "POST" and path == "/v1/memories/extract":
                self._send(201, self.server.store.rooms_v3.extract(self._read_json()))
                return
            if method == "POST" and path == "/v1/memories/recall-room":
                st_code, payload = self.server.store.rooms_v3.recall_room(self._read_json())
                self._send(st_code, payload)
                return
            if method == "POST" and path == "/v1/memories/recall":
                b = self._read_json()
                if b.get("target_room_id") or b.get("room_id"):
                    st_code, payload = self.server.store.rooms_v3.recall_room(b)
                    self._send(st_code, payload)
                    return
                self._send(200, self.server.store.recall(
                    str(b.get("query") or ""),
                    top_k=int(b.get("topK") or 5),
                    viewer_scope=str(b.get("viewerScope") or "owner"),
                    memory_type=b.get("memoryType"),
                    entity_mention=b.get("entityMention"),
                    include_historical=bool(b.get("includeHistorical", False)),
                ))
                return
            if method == "POST" and path == "/v1/memories/export-md":
                b = self._read_json()
                self._send(200, self.server.store.export_markdown_snapshot(
                    user_profile=b.get("userProfile"),
                    source_type=str(b.get("sourceType") or "owner_direct"),
                ))
                return
            if method == "POST" and path == "/v1/memories/forget":
                b = self._read_json()
                trace_hdr = (self.headers.get("X-Trace-Id") or self.headers.get("X-Request-Id") or "").strip() or None
                self._send(200, self.server.store.forget(
                    memory_id=b.get("memoryId"),
                    entity_mention=b.get("entityMention"),
                    actor_urn=b.get("actorUrn"),
                    trace_id=b.get("traceId") or trace_hdr,
                ))
                return
            if method == "POST" and path == "/v1/instincts/record":
                b = self._read_json()
                self._send(200, self.server.instincts.record(
                    domain=str(b.get("domain") or "general"),
                    rule=str(b.get("rule") or ""),
                    confidence_delta=float(b.get("confidenceDelta") or 0.2),
                    ttl_sec=int(b["ttlSec"]) if b.get("ttlSec") is not None else None,
                ))
                return
            if method == "GET" and path == "/v1/instincts/list":
                from urllib.parse import parse_qs
                qs = parse_qs(self.path.split("?", 1)[1]) if "?" in self.path else {}
                dom = (qs.get("domain") or [None])[0]
                mc = float((qs.get("minConfidence") or ["0"])[0])
                self._send(200, self.server.instincts.list_active(domain=dom, min_confidence=mc))
                return
            raise MemsealError("Not found", 404, "not_found", "Not Found", retryable=False)
        except MemsealError as exc:
            extra = {"WWW-Authenticate": 'Bearer realm="memseal"'} if exc.status == 401 else None
            self._send(exc.status, exc.to_problem(path), content_type="application/problem+json; charset=utf-8", extra_headers=extra)
        except Exception:
            err = MemsealError("Internal server error", 500, "internal_error", "Internal Server Error", retryable=True)
            self._send(500, err.to_problem(path), content_type="application/problem+json; charset=utf-8")

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")


def create_server(store: MemsealStore, host: str = "127.0.0.1", port: int = 8796, **kwargs: Any) -> _MemsealServer:
    return _MemsealServer((host, port), MemsealHandler, store, **kwargs)

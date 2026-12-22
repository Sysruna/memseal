"""Stateless MCP 2026-07-28 + stdio JSON-RPC 2.0 server for memseal (with FastMCP-style annotations)."""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, List, Optional, TextIO

from . import __version__
from .errors import MemsealError
from .store import MemsealStore

MCP_PROTOCOL_VERSION = "2026-07-28"

TOOLS: List[Dict[str, Any]] = [
    {
        "name": "memseal_remember",
        "description": "Store a provenance-verified, pre-memory PII-scrubbed memory with optional bi-temporal factKey superseding.",
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {"type": "string"},
                "memoryType": {"type": "string", "enum": ["episodic", "semantic", "temporal", "relationship", "task"]},
                "entities": {"type": "array", "items": {"type": "string"}},
                "visibility": {"type": "string"},
                "pinnedCore": {"type": "boolean"},
                "toolReceiptId": {"type": "string"},
                "sourceType": {"type": "string"},
                "factKey": {"type": "string"},
            },
            "required": ["content"],
            "additionalProperties": False,
        },
    },
    {
        "name": "memseal_recall",
        "description": "Recall active memories using Korean Jamo/alias resolution and hybrid BM25 + vector RRF (k=60).",
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "topK": {"type": "integer", "minimum": 1, "maximum": 25},
                "viewerScope": {"type": "string"},
                "memoryType": {"type": "string"},
                "entityMention": {"type": "string"},
                "includeHistorical": {"type": "boolean"},
            },
            "required": ["query"],
            "additionalProperties": False,
        },
    },
    {
        "name": "memseal_core",
        "description": "Fetch the <500-token Core Memory summary block.",
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "memseal_forget",
        "description": "Cryptographically wipe matching memories and emit a v0.2.2 revocation receipt.",
        "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {"memoryId": {"type": "string"}, "entityMention": {"type": "string"}},
            "additionalProperties": False,
        },
    },
]


class MemsealMCPServer:
    def __init__(self, store: MemsealStore):
        self.store = store

    def discover_payload(self) -> Dict[str, Any]:
        return {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "stateless": True,
            "contractsVersion": "0.2.2",
            "serverInfo": {
                "name": "memseal",
                "version": __version__,
                "serviceUrn": f"urn:x-sysruna:adapter:sysruna/memseal@{__version__}",
            },
            "capabilities": {"tools": {"listChanged": False}, "statelessDiscovery": True},
            "oauthProtectedResource": "/.well-known/oauth-protected-resource",
            "tools": TOOLS,
        }

    def handle_message(self, msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        mid = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") or {}
        if method == "notifications/initialized":
            return None
        if method == "server/discover":
            return {"jsonrpc": "2.0", "id": mid, "result": self.discover_payload()}
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "serverInfo": {"name": "memseal", "version": __version__},
                    "capabilities": {"tools": {}},
                },
            }
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
        if method == "tools/call":
            name = str(params.get("name") or "")
            args = params.get("arguments") or {}
            try:
                if name == "memseal_remember":
                    res = self.store.remember(
                        content=str(args.get("content") or ""),
                        memory_type=str(args.get("memoryType") or "episodic"),
                        entities=list(args.get("entities") or []),
                        visibility=str(args.get("visibility") or "private"),
                        pinned_core=bool(args.get("pinnedCore", False)),
                        tool_receipt_id=args.get("toolReceiptId"),
                        source_type=str(args.get("sourceType") or "tool_receipt"),
                        fact_key=args.get("factKey"),
                    )
                elif name == "memseal_recall":
                    res = self.store.recall(
                        str(args.get("query") or ""),
                        top_k=int(args.get("topK") or 5),
                        viewer_scope=str(args.get("viewerScope") or "owner"),
                        memory_type=args.get("memoryType"),
                        entity_mention=args.get("entityMention"),
                        include_historical=bool(args.get("includeHistorical", False)),
                    )
                elif name == "memseal_core":
                    res = self.store.core_memory()
                elif name == "memseal_forget":
                    res = self.store.forget(memory_id=args.get("memoryId"), entity_mention=args.get("entityMention"))
                else:
                    raise MemsealError(f"Unknown tool: {name}", 404, "unknown_tool", retryable=False)
                return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}], "isError": False}}
            except MemsealError as exc:
                return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": json.dumps(exc.to_problem())}], "isError": True}}
        return None if mid is None else {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "Method not found"}}

    def serve_stdio(self, stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> None:
        for line in stdin:
            line = line.strip()
            if not line:
                continue
            resp = self.handle_message(json.loads(line))
            if resp is not None:
                stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                stdout.flush()

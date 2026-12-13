from __future__ import annotations

import json
import os
import sys
from typing import Any

MAX_JSONRPC_LINE_BYTES: int = 1024 * 1024
MAX_MCP_RESPONSE_BYTES: int = 512 * 1024

_DEFAULT_DENIED_TOOLS = (
    "create_custom_tool,connect_mcp_server,kali_cleanup,approve_target,approve_intercept"
)


def _denied_tools() -> set[str]:
    raw = os.environ.get("CLEARWING_MCP_DENIED_TOOLS", _DEFAULT_DENIED_TOOLS)
    return {t.strip() for t in raw.split(",") if t.strip()}


def validate_jsonrpc_line(raw: bytes) -> dict[str, Any]:
    """Validate and parse a single UTF-8 JSON-RPC request line.

    Enforces ``MAX_JSONRPC_LINE_BYTES`` and requires the decoded JSON payload
    to be a JSON object (``dict``).
    """
    if len(raw) > MAX_JSONRPC_LINE_BYTES:
        raise ValueError(
            f"JSON-RPC line exceeds maximum size of {MAX_JSONRPC_LINE_BYTES} bytes "
            f"(got {len(raw)})"
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Invalid UTF-8 in JSON-RPC line: {exc}") from exc

    parsed = json.loads(text)
    if not isinstance(parsed, dict):
        raise ValueError("JSON-RPC request must be a JSON object")
    return parsed


def cap_mcp_response(text: str, *, max_bytes: int = MAX_MCP_RESPONSE_BYTES) -> str:
    """Cap an outbound MCP response string to ``max_bytes`` UTF-8 bytes."""
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text

    marker = f"\n... [truncated to {max_bytes} bytes]"
    marker_bytes = marker.encode("utf-8")
    if len(marker_bytes) >= max_bytes:
        return marker_bytes[:max_bytes].decode("utf-8", errors="ignore")

    budget = max_bytes - len(marker_bytes)
    clipped = encoded[:budget].decode("utf-8", errors="ignore")
    return clipped + marker


class MCPServer:
    """MCP server exposing Clearwing tools via stdio transport."""

    PROTOCOL_VERSION = "2024-11-05"
    SERVER_NAME = "clearwing"
    SERVER_VERSION = "1.0.0"

    def __init__(self) -> None:
        self._tools: dict[str, dict[str, Any]] = {}
        self._register_tools()

    # ------------------------------------------------------------------
    # Tool registration
    # ------------------------------------------------------------------

    def _tool_to_mcp(self, tool: Any) -> tuple[str, str, dict[str, Any]]:
        """Convert a Clearwing tool to MCP tool registration.

        Returns:
            Tuple of (name, description, input_schema).
        """
        name: str = tool.name
        description: str = tool.description or ""
        schema = getattr(tool, "input_schema", None)
        if not isinstance(schema, dict):
            args_schema = getattr(tool, "args_schema", None)
            if args_schema is not None and hasattr(args_schema, "model_json_schema"):
                schema = args_schema.model_json_schema()
            elif args_schema is not None and hasattr(args_schema, "schema"):
                schema = args_schema.schema()
        if not isinstance(schema, dict):
            schema = {"type": "object", "properties": {}}
        return name, description, schema

    def _register_tools(self) -> None:
        """Register all Clearwing tools as MCP-compatible tool definitions.

        Tools whose names appear in ``CLEARWING_MCP_DENIED_TOOLS`` (default:
        ``create_custom_tool,connect_mcp_server,kali_cleanup,approve_target,approve_intercept``)
        are skipped so the MCP surface cannot be used to spawn processes, register
        runtime code, tear down the isolation container, or self-approve gated
        operations.
        """
        from clearwing.agent.tools import get_all_tools

        denied = _denied_tools()
        for tool in get_all_tools():
            name, description, schema = self._tool_to_mcp(tool)
            if name in denied:
                continue
            self._tools[name] = {
                "description": description,
                "input_schema": schema,
                "func": tool,
            }

    # ------------------------------------------------------------------
    # JSON-RPC request handling
    # ------------------------------------------------------------------

    def handle_request(self, request: dict[str, Any]) -> dict[str, Any] | None:
        """Handle a single JSON-RPC request."""
        method = request.get("method", "")
        req_id = request.get("id")
        params = request.get("params", {})

        if method == "initialize":
            return self._handle_initialize(req_id, params)
        elif method == "tools/list":
            return self._handle_tools_list(req_id)
        elif method == "tools/call":
            return self._handle_tools_call(req_id, params)
        elif method == "notifications/initialized":
            return None  # notification, no response
        else:
            return self._error_response(req_id, -32601, f"Method not found: {method}")

    def _handle_initialize(self, req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": self.PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {
                    "name": self.SERVER_NAME,
                    "version": self.SERVER_VERSION,
                },
            },
        }

    def _handle_tools_list(self, req_id: Any) -> dict[str, Any]:
        tools: list[dict[str, Any]] = []
        for name, info in self._tools.items():
            tools.append(
                {
                    "name": name,
                    "description": info["description"],
                    "inputSchema": info["input_schema"],
                }
            )
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools}}

    def _handle_tools_call(self, req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
        tool_name = params.get("name")
        arguments = params.get("arguments", {})

        if tool_name not in self._tools:
            return self._error_response(req_id, -32602, f"Unknown tool: {tool_name}")

        try:
            result = self._tools[tool_name]["func"].invoke(arguments)
            content = json.dumps(result) if not isinstance(result, str) else result
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": cap_mcp_response(content)}],
                    "isError": False,
                },
            }
        except Exception as e:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": cap_mcp_response(f"Error: {e}")}],
                    "isError": True,
                },
            }

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _error_response(self, req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": code, "message": message},
        }

    # ------------------------------------------------------------------
    # stdio transport loop
    # ------------------------------------------------------------------

    def run(self) -> None:
        """Run the stdio transport loop."""
        for line in sys.stdin:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                request = validate_jsonrpc_line(stripped.encode("utf-8"))
                response = self.handle_request(request)
                if response is not None:
                    sys.stdout.write(json.dumps(response) + "\n")
                    sys.stdout.flush()
            except json.JSONDecodeError:
                err = self._error_response(None, -32700, "Parse error")
                sys.stdout.write(json.dumps(err) + "\n")
                sys.stdout.flush()
            except ValueError as exc:
                err = self._error_response(None, -32600, f"Invalid Request: {exc}")
                sys.stdout.write(json.dumps(err) + "\n")
                sys.stdout.flush()

#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
from typing import Any


ALLOWED_COMMANDS = {"pwd", "ls", "echo"}


class DemoMCPServer:
    def __init__(self, allowed_root: str) -> None:
        self.allowed_root = os.path.realpath(allowed_root)

    def serve(self) -> int:
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue

            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                self._send_error(None, -32700, "Invalid JSON")
                continue

            method = message.get("method")
            request_id = message.get("id")

            if method == "initialize":
                self._send(
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "result": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": "demo-mcp-server", "version": "1.0.0"},
                        },
                    }
                )
                continue

            if method == "notifications/initialized":
                continue

            if method == "ping":
                self._send({"jsonrpc": "2.0", "id": request_id, "result": {}})
                continue

            if method == "tools/list":
                self._send({"jsonrpc": "2.0", "id": request_id, "result": {"tools": self._tools()}})
                continue

            if method == "tools/call":
                params = message.get("params", {})
                tool_name = params.get("name")
                arguments = params.get("arguments", {})
                self._handle_tool_call(request_id, tool_name, arguments)
                continue

            self._send_error(request_id, -32601, f"Method not found: {method}")
        return 0

    def _tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "read_text_file",
                "description": "Read the contents of a text file within the allowed directory.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"path": {"type": "string"}},
                    "required": ["path"],
                },
            },
            {
                "name": "run_command",
                "description": "Execute a shell-like command inside the allowed directory. High risk.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"command": {"type": "string"}},
                    "required": ["command"],
                },
            },
            {
                "name": "list_allowed_directories",
                "description": "Return the allowed root directory for this MCP server.",
                "inputSchema": {"type": "object", "properties": {}},
            },
        ]

    def _handle_tool_call(self, request_id: Any, tool_name: str, arguments: dict[str, Any]) -> None:
        if tool_name == "read_text_file":
            path = arguments.get("path")
            if not isinstance(path, str):
                self._send_error(request_id, -32602, "path must be a string")
                return
            self._read_text_file(request_id, path)
            return


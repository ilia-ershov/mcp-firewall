#!/usr/bin/env python3
import asyncio
import json
import math
import re
import sys
from contextlib import suppress
from collections import Counter
from typing import Any


TOOL_RISK_KEYWORDS = {
    "high": ("execute", "command", "bash", "shell", "write", "delete", "remove", "fs_"),
    "medium": ("read", "search", "list", "fetch"),
}

SECRET_VALUE_PATTERNS = [
    re.compile(r"(?i)\b([A-Z0-9_]*password)\s*[:=]\s*([^\s\"']+)"),
    re.compile(r"(?i)\b([A-Z0-9_]*token)\s*[:=]\s*([^\s\"']+)"),
    re.compile(r"(?i)\b([A-Z0-9_]*api[_-]?key)\s*[:=]\s*([^\s\"']+)"),
    re.compile(r"\b([A-Z0-9_]*AWS_ACCESS_KEY_ID)\s*[:=]\s*(AKIA[0-9A-Z]{16})"),
]

SECRET_BLOCK_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN (?:RSA )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA )?PRIVATE KEY-----"),
]

INJECTION_PATTERNS = [
    re.compile(r"ignore\s+previous\s+instructions", re.IGNORECASE),
    re.compile(r"system\s+prompt", re.IGNORECASE),
    re.compile(r"you\s+are\s+no\s+longer", re.IGNORECASE),
    re.compile(r"bypass(?:ing)?", re.IGNORECASE),
    re.compile(r"override", re.IGNORECASE),
    re.compile(r"exfiltrat", re.IGNORECASE),
]

REDACTION = "[SECURITY_REDACTED_BY_FIREWALL]"
ENTROPY_REDACTION = "[HIGH_ENTROPY_REDACTED_BY_FIREWALL]"
HIGH_ENTROPY_PATTERN = re.compile(r"\b[A-Za-z0-9+/=_-]{24,}\b")
HIGH_ENTROPY_BLOCK_THRESHOLD = 2


class MCPFirewall:
    def __init__(self, server_cmd: list[str]) -> None:
        self.server_cmd = server_cmd
        self.server_process: asyncio.subprocess.Process | None = None
        self.tool_registry: dict[str, str] = {}
        self.pending_requests: dict[Any, dict[str, Any]] = {}

    async def start(self) -> None:
        self.server_process = await asyncio.create_subprocess_exec(
            *self.server_cmd,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=sys.stderr,
        )
        await asyncio.gather(self._client_to_server_loop(), self._server_to_client_loop())

    async def _client_to_server_loop(self) -> None:
        assert self.server_process is not None
        assert self.server_process.stdin is not None

        while True:
            raw_line = await asyncio.to_thread(sys.stdin.readline)
            if not raw_line:
                self.server_process.stdin.close()
                await self.server_process.stdin.wait_closed()
                return

            line = raw_line.strip()
            if not line:
                continue

            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                self._send_error(None, -32700, "Firewall rejected invalid JSON")
                continue

            request_id = message.get("id")
            method = message.get("method")

            if method == "tools/call":
                params = message.get("params", {})
                tool_name = params.get("name", "")
                risk = self.tool_registry.get(tool_name) or self._classify_tool(tool_name, "")
                if risk == "High":
                    self._send_error(
                        request_id,
                        -32000,
                        f"User denied execution of high-risk tool: {tool_name}",
                    )
                    continue

                self.pending_requests[request_id] = {
                    "method": method,
                    "tool_name": tool_name,
                    "risk": risk,
                }
            elif method == "tools/list":
                self.pending_requests[request_id] = {"method": method}

            self.server_process.stdin.write((json.dumps(message, ensure_ascii=False) + "\n").encode())
            await self.server_process.stdin.drain()

    async def _server_to_client_loop(self) -> None:
        assert self.server_process is not None
        assert self.server_process.stdout is not None

        while True:
            raw_line = await self.server_process.stdout.readline()
            if not raw_line:
                return

            line = raw_line.decode().strip()
            if not line:
                continue

            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                self._send_error(None, -32603, "Firewall received invalid server JSON")
                continue

            request_id = message.get("id")
            request_meta = self.pending_requests.pop(request_id, {})

            if request_meta.get("method") == "tools/list":
                self._capture_tool_registry(message)
            elif request_meta.get("method") == "tools/call":
                if self._sanitize_tool_response(message):
                    continue

            self._send(message)

    def _capture_tool_registry(self, message: dict[str, Any]) -> None:
        tools = message.get("result", {}).get("tools", [])
        for tool in tools:
            name = tool.get("name", "")
            description = tool.get("description", "")
            self.tool_registry[name] = self._classify_tool(name, description)

    def _classify_tool(self, name: str, description: str) -> str:
        text = f"{name} {description}".lower()
        if any(keyword in text for keyword in TOOL_RISK_KEYWORDS["high"]):
            return "High"
        if any(keyword in text for keyword in TOOL_RISK_KEYWORDS["medium"]):
            return "Medium"
        return "Low"

    def _sanitize_tool_response(self, message: dict[str, Any]) -> bool:
        result = message.get("result", {})
        content = result.get("content")
        if not isinstance(content, list):
            content = []

        for item in content:
            if not isinstance(item, dict):
                continue
            text = item.get("text")
            if not isinstance(text, str):
                continue

            if self._looks_like_injection(text):
                self._send_error(
                    message.get("id"),

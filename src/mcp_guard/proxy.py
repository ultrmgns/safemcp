"""Stdio MCP proxy that intercepts JSON-RPC 2.0 messages for security checks."""

from __future__ import annotations

import json
import logging
import subprocess
import sys
import time
from typing import Any

from mcp_guard.guard import MCPGuard

logger = logging.getLogger("mcp_guard.proxy")


class MCPProxy:
    """Transparent security proxy for MCP servers.

    Sits between an MCP client and server, intercepting tools/call requests
    to validate inputs and check responses for anomalies.
    """

    def __init__(
        self,
        command: list[str],
        guard_config: dict[str, Any] | None = None,
    ):
        """
        Args:
            command: Child MCP server command (e.g. ["npx", "@modelcontextprotocol/server-git"]).
            guard_config: Optional MCPGuard configuration dict.
        """
        self.command = command
        self.guard = MCPGuard(guard_config)
        self._child: subprocess.Popen[bytes] | None = None

    def _start_child(self) -> subprocess.Popen[bytes]:
        """Spawn the child MCP server process."""
        return subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    def _make_error_response(
        self, request_id: Any, code: int, message: str
    ) -> dict[str, Any]:
        """Build a JSON-RPC 2.0 error response."""
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": code, "message": message},
        }

    def _forward_to_child(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """Send a message to the child and read one response line."""
        if self._child is None or self._child.stdin is None or self._child.stdout is None:
            return None

        line = json.dumps(message) + "\n"
        try:
            self._child.stdin.write(line.encode("utf-8"))
            self._child.stdin.flush()
        except (BrokenPipeError, OSError):
            return None

        try:
            response_line = self._child.stdout.readline()
        except (BrokenPipeError, OSError):
            return None

        if not response_line:
            return None

        try:
            return json.loads(response_line.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return None

    def _handle_tools_call(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """Handle a tools/call request with security checks."""
        params = message.get("params", {})
        tool_name = params.get("name", "unknown")
        arguments = params.get("arguments", {})
        request_id = message.get("id")

        # Pre-call validation
        validation = self.guard.check_request(tool_name, arguments)

        if not validation.safe:
            violation_summary = "; ".join(validation.violations)
            logger.warning("Blocked tools/call to %s: %s", tool_name, violation_summary)
            return self._make_error_response(
                request_id,
                -32600,
                f"Blocked by MCP Guard: {violation_summary}",
            )

        # Forward to child
        start = time.monotonic()
        response = self._forward_to_child(message)
        duration_ms = (time.monotonic() - start) * 1000

        if response is not None:
            # Post-call anomaly check
            anomaly = self.guard.check_response(
                tool_name, arguments, response, duration_ms
            )
            if anomaly.warnings:
                logger.warning(
                    "Anomaly detected in %s response (score=%.2f): %s",
                    tool_name,
                    anomaly.score,
                    "; ".join(anomaly.warnings),
                )

        return response

    def handle_message(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """Route a single JSON-RPC message.

        tools/call requests go through security checks.
        All other methods pass through unmodified.
        """
        method = message.get("method", "")

        if method == "tools/call":
            return self._handle_tools_call(message)

        # Pass through all other methods (initialize, tools/list, etc.)
        return self._forward_to_child(message)

    def run(self, input_stream=None, output_stream=None) -> int:
        """Main proxy loop.

        Reads JSON-RPC messages from stdin line-by-line,
        processes them, and writes responses to stdout.

        Args:
            input_stream: Input stream (defaults to sys.stdin.buffer).
            output_stream: Output stream (defaults to sys.stdout.buffer).

        Returns:
            Exit code (0 for normal shutdown).
        """
        input_stream = input_stream or sys.stdin.buffer
        output_stream = output_stream or sys.stdout.buffer

        self._child = self._start_child()

        try:
            for raw_line in input_stream:
                if isinstance(raw_line, bytes):
                    line = raw_line.decode("utf-8").strip()
                else:
                    line = raw_line.strip()

                if not line:
                    continue

                try:
                    message = json.loads(line)
                except json.JSONDecodeError:
                    logger.debug("Skipping non-JSON line: %s", line[:80])
                    continue

                response = self.handle_message(message)

                if response is not None:
                    out_line = json.dumps(response) + "\n"
                    output_stream.write(out_line.encode("utf-8"))
                    output_stream.flush()
        except KeyboardInterrupt:
            pass
        finally:
            if self._child is not None:
                self._child.terminate()
                try:
                    self._child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self._child.kill()

        return 0

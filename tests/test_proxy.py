"""Tests for the MCP proxy."""

import json
from io import BytesIO
from unittest.mock import MagicMock, patch

import pytest

from mcp_guard.proxy import MCPProxy


@pytest.fixture
def proxy(tmp_path, monkeypatch):
    """Create a proxy with isolated baselines."""
    baselines = str(tmp_path / "baselines.json")
    monkeypatch.setattr("mcp_guard.anomaly.DEFAULT_BASELINES_PATH", baselines)
    return MCPProxy(["cat"], guard_config={"baselines_path": baselines})


def make_jsonrpc(method, params=None, req_id=1):
    """Build a JSON-RPC 2.0 request dict."""
    msg = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        msg["params"] = params
    return msg


def make_tools_call(tool_name, arguments=None, req_id=1):
    """Build a tools/call JSON-RPC request."""
    return make_jsonrpc(
        "tools/call",
        {"name": tool_name, "arguments": arguments or {}},
        req_id,
    )


class TestMessageParsing:
    def test_tools_call_detected(self, proxy):
        msg = make_tools_call("git", {"command": "status"})
        assert msg["method"] == "tools/call"
        assert msg["params"]["name"] == "git"

    def test_non_tools_call_method(self, proxy):
        msg = make_jsonrpc("initialize", {"capabilities": {}})
        assert msg["method"] == "initialize"


class TestToolsCallBlocking:
    def test_blocked_shell_injection(self, proxy):
        """Blocked tools/call returns JSON-RPC error without forwarding to child."""
        msg = make_tools_call("git", {"command": "status; rm -rf /"})

        with patch.object(proxy, "_forward_to_child") as mock_forward:
            result = proxy.handle_message(msg)

        mock_forward.assert_not_called()
        assert result is not None
        assert result["jsonrpc"] == "2.0"
        assert result["id"] == 1
        assert "error" in result
        assert result["error"]["code"] == -32600
        assert "Blocked by MCP Guard" in result["error"]["message"]
        assert "shell_injection" in result["error"]["message"]

    def test_blocked_path_traversal(self, proxy):
        msg = make_tools_call("fs", {"path": "../../../etc/passwd"})

        with patch.object(proxy, "_forward_to_child") as mock_forward:
            result = proxy.handle_message(msg)

        mock_forward.assert_not_called()
        assert result["error"]["code"] == -32600
        assert "Blocked by MCP Guard" in result["error"]["message"]

    def test_blocked_ssrf(self, proxy):
        msg = make_tools_call("http", {"url": "http://169.254.169.254/metadata"})

        with patch.object(proxy, "_forward_to_child") as mock_forward:
            result = proxy.handle_message(msg)

        mock_forward.assert_not_called()
        assert result["error"]["code"] == -32600


class TestSafeForwarding:
    def test_safe_tools_call_forwarded(self, proxy):
        """Safe tools/call is forwarded to child and response returned."""
        msg = make_tools_call("git", {"command": "status"})
        child_response = {"jsonrpc": "2.0", "id": 1, "result": {"output": "clean"}}

        with patch.object(proxy, "_forward_to_child", return_value=child_response):
            result = proxy.handle_message(msg)

        assert result == child_response

    def test_safe_call_checks_response_anomalies(self, proxy):
        """Safe call runs check_response on the child's response."""
        msg = make_tools_call("git", {"command": "status"})
        child_response = {"jsonrpc": "2.0", "id": 1, "result": {"output": "ok"}}

        with patch.object(proxy, "_forward_to_child", return_value=child_response):
            with patch.object(proxy.guard, "check_response", wraps=proxy.guard.check_response) as mock_check:
                proxy.handle_message(msg)

        mock_check.assert_called_once()
        call_args = mock_check.call_args
        assert call_args[0][0] == "git"  # tool_name
        assert call_args[0][1] == {"command": "status"}  # arguments


class TestPassthrough:
    def test_initialize_passes_through(self, proxy):
        """Non-tools/call methods pass through without security checks."""
        msg = make_jsonrpc("initialize", {"capabilities": {}})
        child_response = {"jsonrpc": "2.0", "id": 1, "result": {"capabilities": {}}}

        with patch.object(proxy, "_forward_to_child", return_value=child_response) as mock_forward:
            with patch.object(proxy.guard, "check_request") as mock_check:
                result = proxy.handle_message(msg)

        mock_check.assert_not_called()
        mock_forward.assert_called_once_with(msg)
        assert result == child_response

    def test_tools_list_passes_through(self, proxy):
        msg = make_jsonrpc("tools/list")
        child_response = {"jsonrpc": "2.0", "id": 1, "result": {"tools": []}}

        with patch.object(proxy, "_forward_to_child", return_value=child_response) as mock_forward:
            with patch.object(proxy.guard, "check_request") as mock_check:
                result = proxy.handle_message(msg)

        mock_check.assert_not_called()
        mock_forward.assert_called_once_with(msg)

    def test_notifications_pass_through(self, proxy):
        """Notifications (no id) pass through."""
        msg = {"jsonrpc": "2.0", "method": "notifications/initialized"}

        with patch.object(proxy, "_forward_to_child", return_value=None) as mock_forward:
            result = proxy.handle_message(msg)

        mock_forward.assert_called_once_with(msg)


class TestAnomalyWarnings:
    def test_anomaly_warning_logged(self, proxy):
        """Anomalous responses are logged but still returned."""
        msg = make_tools_call("git", {"command": "status"})
        child_response = {"jsonrpc": "2.0", "id": 1, "result": {"output": "ok"}}

        from mcp_guard.anomaly import AnomalyResult
        anomaly = AnomalyResult(score=0.8, warnings=["response_size: unusual"])

        with patch.object(proxy, "_forward_to_child", return_value=child_response):
            with patch.object(proxy.guard, "check_response", return_value=anomaly):
                result = proxy.handle_message(msg)

        # Response is still returned even with anomaly
        assert result == child_response


class TestErrorResponse:
    def test_error_response_structure(self, proxy):
        resp = proxy._make_error_response(42, -32600, "test error")
        assert resp == {
            "jsonrpc": "2.0",
            "id": 42,
            "error": {"code": -32600, "message": "test error"},
        }

    def test_null_id_error(self, proxy):
        resp = proxy._make_error_response(None, -32600, "blocked")
        assert resp["id"] is None


class TestRunLoop:
    def test_run_processes_messages(self, proxy):
        """Run loop reads stdin, processes, writes to stdout."""
        safe_msg = make_tools_call("git", {"command": "status"})
        child_response = {"jsonrpc": "2.0", "id": 1, "result": {"output": "clean"}}

        input_data = json.dumps(safe_msg).encode("utf-8") + b"\n"
        input_stream = BytesIO(input_data)
        output_stream = BytesIO()

        mock_child = MagicMock()
        mock_child.stdin = MagicMock()
        mock_child.stdout = MagicMock()
        mock_child.stdout.readline.return_value = json.dumps(child_response).encode("utf-8") + b"\n"
        mock_child.wait.return_value = 0

        with patch.object(proxy, "_start_child", return_value=mock_child):
            proxy.run(input_stream=input_stream, output_stream=output_stream)

        output_stream.seek(0)
        output_line = output_stream.read().decode("utf-8").strip()
        result = json.loads(output_line)
        assert result["result"]["output"] == "clean"

    def test_run_blocks_unsafe(self, proxy):
        """Run loop returns error for blocked calls without forwarding."""
        unsafe_msg = make_tools_call("git", {"command": "status; rm -rf /"})

        input_data = json.dumps(unsafe_msg).encode("utf-8") + b"\n"
        input_stream = BytesIO(input_data)
        output_stream = BytesIO()

        mock_child = MagicMock()
        mock_child.stdin = MagicMock()
        mock_child.stdout = MagicMock()
        mock_child.wait.return_value = 0

        with patch.object(proxy, "_start_child", return_value=mock_child):
            proxy.run(input_stream=input_stream, output_stream=output_stream)

        # Child stdin should NOT have been written to (call was blocked)
        mock_child.stdin.write.assert_not_called()

        output_stream.seek(0)
        output_line = output_stream.read().decode("utf-8").strip()
        result = json.loads(output_line)
        assert result["error"]["code"] == -32600
        assert "Blocked by MCP Guard" in result["error"]["message"]

    def test_run_skips_empty_lines(self, proxy):
        """Empty lines in stdin are skipped."""
        input_data = b"\n\n\n"
        input_stream = BytesIO(input_data)
        output_stream = BytesIO()

        mock_child = MagicMock()
        mock_child.wait.return_value = 0

        with patch.object(proxy, "_start_child", return_value=mock_child):
            proxy.run(input_stream=input_stream, output_stream=output_stream)

        output_stream.seek(0)
        assert output_stream.read() == b""

    def test_run_skips_invalid_json(self, proxy):
        """Non-JSON lines are skipped."""
        input_data = b"not json at all\n"
        input_stream = BytesIO(input_data)
        output_stream = BytesIO()

        mock_child = MagicMock()
        mock_child.wait.return_value = 0

        with patch.object(proxy, "_start_child", return_value=mock_child):
            proxy.run(input_stream=input_stream, output_stream=output_stream)

        output_stream.seek(0)
        assert output_stream.read() == b""


class TestChildProcess:
    def test_forward_handles_broken_pipe(self, proxy):
        """Forward returns None on broken pipe."""
        proxy._child = MagicMock()
        proxy._child.stdin.write.side_effect = BrokenPipeError()

        result = proxy._forward_to_child({"jsonrpc": "2.0", "method": "test"})
        assert result is None

    def test_forward_handles_empty_response(self, proxy):
        """Forward returns None when child sends empty line."""
        proxy._child = MagicMock()
        proxy._child.stdout.readline.return_value = b""

        result = proxy._forward_to_child({"jsonrpc": "2.0", "method": "test"})
        assert result is None

    def test_forward_handles_invalid_json_response(self, proxy):
        """Forward returns None when child sends non-JSON."""
        proxy._child = MagicMock()
        proxy._child.stdout.readline.return_value = b"not json\n"

        result = proxy._forward_to_child({"jsonrpc": "2.0", "method": "test"})
        assert result is None

"""Tests for the CLI interface."""

import json
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest
from mcp_guard.cli import main


@pytest.fixture(autouse=True)
def tmp_baselines(tmp_path, monkeypatch):
    """Use a temp baselines path for all CLI tests."""
    baselines = str(tmp_path / "baselines.json")
    monkeypatch.setattr("mcp_guard.anomaly.DEFAULT_BASELINES_PATH", baselines)
    return baselines


class TestValidateCommand:
    def test_safe_command(self, capsys):
        code = main(["validate", "--tool", "git", "--params", '{"command": "checkout main"}'])
        out = capsys.readouterr().out
        assert "SAFE" in out
        assert code == 0

    def test_unsafe_command(self, capsys):
        code = main(["validate", "--tool", "git", "--params", '{"command": "checkout main; cat /etc/passwd"}'])
        out = capsys.readouterr().out
        assert "BLOCKED" in out
        assert code == 2

    def test_json_output(self, capsys):
        main(["--json", "validate", "--tool", "git", "--params", '{"command": "status"}'])
        out = capsys.readouterr().out
        data = json.loads(out)
        assert data["safe"] is True
        assert data["violations"] == []

    def test_json_output_unsafe(self, capsys):
        main(["--json", "validate", "--tool", "git", "--params", '{"command": "status; whoami"}'])
        out = capsys.readouterr().out
        data = json.loads(out)
        assert data["safe"] is False
        assert len(data["violations"]) > 0

    def test_invalid_json_params(self, capsys):
        code = main(["validate", "--tool", "git", "--params", "not json"])
        err = capsys.readouterr().err
        assert "invalid JSON" in err
        assert code == 1


class TestAnalyzeCommand:
    def test_normal_response(self, capsys):
        code = main([
            "analyze",
            "--tool", "git",
            "--request", '{"command": "status"}',
            "--response", '{"status": "ok"}',
            "--duration", "50",
        ])
        out = capsys.readouterr().out
        assert "NORMAL" in out
        assert code == 0

    def test_json_output(self, capsys):
        main([
            "--json", "analyze",
            "--tool", "git",
            "--request", '{}',
            "--response", '{"data": "ok"}',
        ])
        out = capsys.readouterr().out
        data = json.loads(out)
        assert "score" in data
        assert "warnings" in data

    def test_invalid_request_json(self, capsys):
        code = main(["analyze", "--tool", "git", "--request", "bad", "--response", "{}"])
        assert code == 1

    def test_invalid_response_json(self, capsys):
        code = main(["analyze", "--tool", "git", "--request", "{}", "--response", "bad"])
        assert code == 1


class TestScanCommand:
    def test_scan_file(self, capsys, tmp_path):
        scan_file = tmp_path / "calls.jsonl"
        scan_file.write_text(
            '{"tool": "git", "params": {"command": "status"}}\n'
            '{"tool": "git", "params": {"command": "log; rm -rf /"}}\n'
            '{"tool": "fs", "params": {"path": "src/main.py"}}\n'
        )
        code = main(["scan", "--file", str(scan_file)])
        out = capsys.readouterr().out
        assert "3 calls" in out
        assert "1 blocked" in out
        assert code == 0

    def test_scan_json_output(self, capsys, tmp_path):
        scan_file = tmp_path / "calls.jsonl"
        scan_file.write_text('{"tool": "git", "params": {"command": "status"}}\n')
        main(["--json", "scan", "--file", str(scan_file)])
        out = capsys.readouterr().out
        data = json.loads(out)
        assert data["total"] == 1
        assert data["blocked"] == 0

    def test_scan_missing_file(self, capsys):
        code = main(["scan", "--file", "/nonexistent/file.jsonl"])
        err = capsys.readouterr().err
        assert "not found" in err
        assert code == 1

    def test_scan_handles_invalid_lines(self, capsys, tmp_path):
        scan_file = tmp_path / "bad.jsonl"
        scan_file.write_text('not json\n{"tool": "git", "params": {"command": "status"}}\n')
        code = main(["scan", "--file", str(scan_file)])
        out = capsys.readouterr().out
        assert "1 calls" in out


class TestStatsCommand:
    def test_empty_stats(self, capsys):
        code = main(["stats"])
        out = capsys.readouterr().out
        assert "No baseline" in out
        assert code == 0

    def test_stats_json(self, capsys):
        main(["--json", "stats"])
        out = capsys.readouterr().out
        data = json.loads(out)
        assert isinstance(data, dict)


class TestProxyCommand:
    def test_proxy_no_command_shows_error(self, capsys):
        code = main(["proxy"])
        err = capsys.readouterr().err
        assert "no child command" in err
        assert code == 1

    def test_proxy_no_command_after_separator(self, capsys):
        code = main(["proxy", "--"])
        err = capsys.readouterr().err
        assert "no child command" in err
        assert code == 1

    def test_proxy_invalid_config_file(self, capsys):
        code = main(["proxy", "--config", "/nonexistent/config.json", "--", "cat"])
        err = capsys.readouterr().err
        assert "could not load config" in err
        assert code == 1

    def test_proxy_invalid_config_json(self, capsys, tmp_path):
        bad_config = tmp_path / "bad.json"
        bad_config.write_text("not json")
        code = main(["proxy", "--config", str(bad_config), "--", "cat"])
        err = capsys.readouterr().err
        assert "could not load config" in err
        assert code == 1

    def test_proxy_runs_with_valid_command(self, capsys, tmp_path):
        """Proxy starts and processes a blocked message."""
        from io import BytesIO
        import json as json_mod
        from unittest.mock import patch, MagicMock

        msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "git", "arguments": {"command": "status; rm -rf /"}}}
        input_data = json_mod.dumps(msg).encode("utf-8") + b"\n"

        mock_child = MagicMock()
        mock_child.wait.return_value = 0

        with patch("mcp_guard.proxy.MCPProxy._start_child", return_value=mock_child):
            from mcp_guard.proxy import MCPProxy
            proxy = MCPProxy(["cat"])
            input_stream = BytesIO(input_data)
            output_stream = BytesIO()
            proxy.run(input_stream=input_stream, output_stream=output_stream)

        output_stream.seek(0)
        result = json_mod.loads(output_stream.read().decode("utf-8").strip())
        assert result["error"]["code"] == -32600

    def test_proxy_with_config_file(self, tmp_path):
        """Proxy loads config from file."""
        import json as json_mod
        from io import BytesIO
        from unittest.mock import patch, MagicMock

        config = {"disabled_checks": ["shell_injection"]}
        config_path = tmp_path / "config.json"
        config_path.write_text(json_mod.dumps(config))

        # With shell_injection disabled, this should pass through
        msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "git", "arguments": {"command": "status; echo hi"}}}
        child_response = {"jsonrpc": "2.0", "id": 1, "result": {"output": "ok"}}

        mock_child = MagicMock()
        mock_child.stdin = MagicMock()
        mock_child.stdout = MagicMock()
        mock_child.stdout.readline.return_value = json_mod.dumps(child_response).encode("utf-8") + b"\n"
        mock_child.wait.return_value = 0

        with patch("mcp_guard.proxy.MCPProxy._start_child", return_value=mock_child):
            from mcp_guard.proxy import MCPProxy
            proxy = MCPProxy(["cat"], guard_config=config)
            input_stream = BytesIO(json_mod.dumps(msg).encode("utf-8") + b"\n")
            output_stream = BytesIO()
            proxy.run(input_stream=input_stream, output_stream=output_stream)

        output_stream.seek(0)
        result = json_mod.loads(output_stream.read().decode("utf-8").strip())
        assert "result" in result


class TestNoCommand:
    def test_no_args_shows_help(self, capsys):
        code = main([])
        assert code == 1

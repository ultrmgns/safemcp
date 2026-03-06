"""Integration tests for the MCPGuard orchestrator."""

import tempfile
import pytest
from mcp_guard.guard import MCPGuard, GuardResult


@pytest.fixture
def guard(tmp_path):
    return MCPGuard(config={"baselines_path": str(tmp_path / "baselines.json")})


def mock_execute(tool_name, params):
    """Simple mock MCP tool executor."""
    return {"status": "ok", "tool": tool_name}


def failing_execute(tool_name, params):
    """Mock executor that raises."""
    raise RuntimeError("connection refused")


class TestCheckRequest:
    def test_safe_request(self, guard):
        result = guard.check_request("git", {"command": "status"})
        assert result.safe

    def test_unsafe_request(self, guard):
        result = guard.check_request("git", {"command": "status; rm -rf /"})
        assert not result.safe
        assert len(result.violations) > 0


class TestCheckResponse:
    def test_normal_response(self, guard):
        result = guard.check_response("git", {}, {"status": "ok"}, duration_ms=50.0)
        assert result.score == 0.0

    def test_builds_baselines(self, guard):
        for _ in range(5):
            guard.check_response("git", {}, {"status": "ok"}, duration_ms=50.0)
        stats = guard.anomaly_detector.get_stats()
        assert stats["git"]["call_count"] == 5


class TestWrap:
    def test_safe_call_executes(self, guard):
        result = guard.wrap("git", {"command": "status"}, mock_execute)
        assert result.allowed
        assert result.response == {"status": "ok", "tool": "git"}
        assert result.validation is not None
        assert result.validation.safe
        assert result.anomaly is not None

    def test_unsafe_call_blocked(self, guard):
        result = guard.wrap("git", {"command": "status; whoami"}, mock_execute)
        assert not result.allowed
        assert result.response is None
        assert result.validation is not None
        assert not result.validation.safe

    def test_unsafe_call_allowed_when_blocking_disabled(self, tmp_path):
        guard = MCPGuard(config={
            "block_on_violation": False,
            "baselines_path": str(tmp_path / "baselines.json"),
        })
        result = guard.wrap("git", {"command": "status; whoami"}, mock_execute)
        assert result.allowed
        assert result.response is not None

    def test_handles_execution_error(self, guard):
        result = guard.wrap("git", {"command": "status"}, failing_execute)
        assert result.allowed
        assert result.response == {"error": "connection refused"}
        assert result.anomaly is not None

    def test_warnings_property(self, guard):
        result = guard.wrap("git", {"command": "status; whoami"}, mock_execute)
        assert len(result.warnings) > 0
        assert any("shell_injection" in w for w in result.warnings)

    def test_safe_call_no_warnings(self, guard):
        result = guard.wrap("git", {"command": "status"}, mock_execute)
        assert result.warnings == []


class TestConfiguration:
    def test_custom_rules_via_config(self, tmp_path):
        guard = MCPGuard(config={
            "custom_rules": [(r"SECRET", "secret token detected")],
            "baselines_path": str(tmp_path / "baselines.json"),
        })
        result = guard.check_request("api", {"token": "my SECRET key"})
        assert not result.safe

    def test_allowlist_via_config(self, tmp_path):
        guard = MCPGuard(config={
            "allowlist": {"deploy": ["run; restart"]},
            "baselines_path": str(tmp_path / "baselines.json"),
        })
        result = guard.check_request("deploy", {"command": "run; restart"})
        assert result.safe

    def test_disabled_checks_via_config(self, tmp_path):
        guard = MCPGuard(config={
            "disabled_checks": ["shell_injection", "ssrf"],
            "baselines_path": str(tmp_path / "baselines.json"),
        })
        result = guard.check_request("git", {"command": "status; echo hi"})
        shell_v = [v for v in result.violations if "shell_injection" in v]
        assert len(shell_v) == 0


class TestGuardResult:
    def test_guard_result_defaults(self):
        r = GuardResult(allowed=True)
        assert r.warnings == []
        assert r.response is None

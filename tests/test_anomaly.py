"""Tests for the AnomalyDetector module."""

import json
import os
import tempfile

import pytest
from mcp_guard.anomaly import AnomalyDetector, AnomalyResult, ToolBaseline


@pytest.fixture
def tmp_baselines(tmp_path):
    return str(tmp_path / "baselines.json")


@pytest.fixture
def detector(tmp_baselines):
    return AnomalyDetector(baselines_path=tmp_baselines)


class TestAnomalyResult:
    def test_result_structure(self):
        result = AnomalyResult(score=0.5, warnings=["test warning"])
        assert result.score == 0.5
        assert result.warnings == ["test warning"]

    def test_default_warnings(self):
        result = AnomalyResult(score=0.0)
        assert result.warnings == []


class TestToolBaseline:
    def test_avg_size_empty(self):
        b = ToolBaseline()
        assert b.avg_size == 0.0

    def test_avg_size(self):
        b = ToolBaseline(call_count=4, total_response_size=400)
        assert b.avg_size == 100.0

    def test_error_rate(self):
        b = ToolBaseline(call_count=10, error_count=2)
        assert b.error_rate == 0.2

    def test_roundtrip_serialization(self):
        b = ToolBaseline(
            call_count=5,
            total_response_size=500,
            total_duration_ms=1000.0,
            error_count=1,
            known_keys=["id", "name"],
        )
        d = b.to_dict()
        b2 = ToolBaseline.from_dict(d)
        assert b2.call_count == 5
        assert b2.avg_size == 100.0
        assert b2.known_keys == ["id", "name"]


class TestBaselineLearning:
    def test_builds_baseline(self, detector):
        for i in range(10):
            detector.check("test_tool", {}, {"result": "ok"}, duration_ms=50.0)
        stats = detector.get_stats()
        assert "test_tool" in stats
        assert stats["test_tool"]["call_count"] == 10

    def test_baseline_persists(self, tmp_baselines):
        det1 = AnomalyDetector(baselines_path=tmp_baselines)
        for i in range(5):
            det1.check("tool_a", {}, {"data": "x"}, duration_ms=30.0)

        det2 = AnomalyDetector(baselines_path=tmp_baselines)
        stats = det2.get_stats()
        assert stats["tool_a"]["call_count"] == 5

    def test_tracks_known_keys(self, detector):
        detector.check("tool_b", {}, {"id": 1, "name": "test"}, duration_ms=10.0)
        stats = detector.get_stats()
        assert set(stats["tool_b"]["known_keys"]) == {"id", "name"}


class TestResponseSizeAnomaly:
    def test_detects_size_anomaly(self, detector):
        # Build baseline with consistent small responses
        for _ in range(10):
            detector.check("sized_tool", {}, {"data": "x"}, duration_ms=10.0)

        # Send a massively larger response
        large_response = {"data": "x" * 100000}
        result = detector.check("sized_tool", {}, large_response, duration_ms=10.0)
        assert result.score > 0.0
        assert any("response_size_anomaly" in w for w in result.warnings)

    def test_normal_size_no_warning(self, detector):
        for _ in range(10):
            detector.check("stable_tool", {}, {"data": "hello"}, duration_ms=10.0)

        result = detector.check("stable_tool", {}, {"data": "world"}, duration_ms=10.0)
        assert result.score == 0.0
        assert result.warnings == []


class TestDurationAnomaly:
    def test_detects_slow_response(self, detector):
        for _ in range(10):
            detector.check("fast_tool", {}, {"ok": True}, duration_ms=50.0)

        result = detector.check("fast_tool", {}, {"ok": True}, duration_ms=50000.0)
        assert result.score > 0.0
        assert any("duration_anomaly" in w for w in result.warnings)


class TestErrorRateSpike:
    def test_detects_error_spike(self, detector):
        for _ in range(10):
            detector.check("reliable_tool", {}, {"result": "ok"}, duration_ms=10.0)

        result = detector.check(
            "reliable_tool", {}, {"error": "something broke"}, duration_ms=10.0
        )
        assert any("error_rate_spike" in w for w in result.warnings)


class TestUnexpectedKeys:
    def test_detects_unexpected_keys(self, detector):
        for _ in range(10):
            detector.check("api_tool", {}, {"id": 1, "name": "test"}, duration_ms=10.0)

        result = detector.check(
            "api_tool",
            {},
            {"id": 1, "name": "test", "secret_admin_key": "pwned"},
            duration_ms=10.0,
        )
        assert any("unexpected_keys" in w for w in result.warnings)


class TestMinBaseline:
    def test_no_anomaly_before_min_calls(self, detector):
        # With only 3 calls (below MIN_BASELINE_CALLS=5), no anomalies should fire
        for _ in range(3):
            detector.check("new_tool", {}, {"data": "x"}, duration_ms=10.0)

        large_response = {"data": "x" * 100000}
        result = detector.check("new_tool", {}, large_response, duration_ms=10.0)
        assert result.score == 0.0
        assert result.warnings == []


class TestGetStats:
    def test_empty_stats(self, detector):
        assert detector.get_stats() == {}

    def test_stats_format(self, detector):
        detector.check("tool_x", {}, {"a": 1}, duration_ms=25.0)
        stats = detector.get_stats()
        assert "tool_x" in stats
        s = stats["tool_x"]
        assert "call_count" in s
        assert "avg_response_size" in s
        assert "avg_duration_ms" in s
        assert "error_rate" in s
        assert "known_keys" in s

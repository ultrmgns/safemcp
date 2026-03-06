"""Response anomaly detection for MCP tool calls."""

from __future__ import annotations

import json
import math
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class AnomalyResult:
    """Result of checking an MCP response for anomalies."""

    score: float  # 0.0 = normal, 1.0 = highly anomalous
    warnings: list[str] = field(default_factory=list)


@dataclass
class ToolBaseline:
    """Learned baseline for a specific tool."""

    call_count: int = 0
    total_response_size: int = 0
    total_duration_ms: float = 0.0
    size_sum_sq: float = 0.0
    duration_sum_sq: float = 0.0
    error_count: int = 0
    known_keys: list[str] = field(default_factory=list)

    @property
    def avg_size(self) -> float:
        return self.total_response_size / self.call_count if self.call_count > 0 else 0.0

    @property
    def avg_duration(self) -> float:
        return self.total_duration_ms / self.call_count if self.call_count > 0 else 0.0

    @property
    def size_stddev(self) -> float:
        if self.call_count < 2:
            return 0.0
        variance = (self.size_sum_sq / self.call_count) - (self.avg_size ** 2)
        return math.sqrt(max(0.0, variance))

    @property
    def duration_stddev(self) -> float:
        if self.call_count < 2:
            return 0.0
        variance = (self.duration_sum_sq / self.call_count) - (self.avg_duration ** 2)
        return math.sqrt(max(0.0, variance))

    @property
    def error_rate(self) -> float:
        return self.error_count / self.call_count if self.call_count > 0 else 0.0

    def to_dict(self) -> dict:
        return {
            "call_count": self.call_count,
            "total_response_size": self.total_response_size,
            "total_duration_ms": self.total_duration_ms,
            "size_sum_sq": self.size_sum_sq,
            "duration_sum_sq": self.duration_sum_sq,
            "error_count": self.error_count,
            "known_keys": self.known_keys,
        }

    @classmethod
    def from_dict(cls, d: dict) -> ToolBaseline:
        return cls(
            call_count=d.get("call_count", 0),
            total_response_size=d.get("total_response_size", 0),
            total_duration_ms=d.get("total_duration_ms", 0.0),
            size_sum_sq=d.get("size_sum_sq", 0.0),
            duration_sum_sq=d.get("duration_sum_sq", 0.0),
            error_count=d.get("error_count", 0),
            known_keys=d.get("known_keys", []),
        )


DEFAULT_BASELINES_PATH = os.path.expanduser("~/.mcp-guard/baselines.json")

# Minimum calls before anomaly detection activates
MIN_BASELINE_CALLS = 5

# Z-score threshold for anomalies
Z_SCORE_THRESHOLD = 3.0

# Error rate spike threshold (relative to baseline)
ERROR_RATE_SPIKE = 0.5


class AnomalyDetector:
    """Detects anomalous MCP tool responses by learning baselines."""

    def __init__(self, baselines_path: str | None = None):
        """
        Args:
            baselines_path: Path to store/load baseline data.
                Defaults to ~/.mcp-guard/baselines.json.
        """
        self.baselines_path = baselines_path or DEFAULT_BASELINES_PATH
        self.baselines: dict[str, ToolBaseline] = {}
        self._load_baselines()

    def check(
        self,
        tool_name: str,
        params: dict[str, Any],
        response: Any,
        duration_ms: float,
    ) -> AnomalyResult:
        """Check a tool response for anomalies and update baselines.

        Args:
            tool_name: The MCP tool that was called.
            params: The parameters passed to the tool.
            response: The response from the tool.
            duration_ms: How long the call took in milliseconds.

        Returns:
            AnomalyResult with anomaly score and warnings.
        """
        warnings: list[str] = []
        scores: list[float] = []

        response_str = json.dumps(response) if not isinstance(response, str) else response
        response_size = len(response_str)
        is_error = self._is_error_response(response)

        baseline = self.baselines.get(tool_name)

        if baseline and baseline.call_count >= MIN_BASELINE_CALLS:
            # Check response size
            size_dev = abs(response_size - baseline.avg_size)
            if baseline.size_stddev > 0:
                z_size = size_dev / baseline.size_stddev
                if z_size > Z_SCORE_THRESHOLD:
                    warnings.append(
                        f"response_size_anomaly: size {response_size} deviates "
                        f"{z_size:.1f} stddevs from baseline avg {baseline.avg_size:.0f}"
                    )
                    scores.append(min(1.0, z_size / 10.0))
            elif size_dev > 0 and baseline.avg_size > 0:
                # Zero stddev but value differs — consistent baseline broken
                ratio = size_dev / baseline.avg_size
                if ratio > 2.0:
                    warnings.append(
                        f"response_size_anomaly: size {response_size} vs "
                        f"consistent baseline of {baseline.avg_size:.0f}"
                    )
                    scores.append(min(1.0, ratio / 10.0))

            # Check duration
            dur_dev = abs(duration_ms - baseline.avg_duration)
            if baseline.duration_stddev > 0:
                z_dur = dur_dev / baseline.duration_stddev
                if z_dur > Z_SCORE_THRESHOLD:
                    warnings.append(
                        f"duration_anomaly: {duration_ms:.0f}ms deviates "
                        f"{z_dur:.1f} stddevs from baseline avg {baseline.avg_duration:.0f}ms"
                    )
                    scores.append(min(1.0, z_dur / 10.0))
            elif dur_dev > 0 and baseline.avg_duration > 0:
                ratio = dur_dev / baseline.avg_duration
                if ratio > 2.0:
                    warnings.append(
                        f"duration_anomaly: {duration_ms:.0f}ms vs "
                        f"consistent baseline of {baseline.avg_duration:.0f}ms"
                    )
                    scores.append(min(1.0, ratio / 10.0))

            # Check error rate spike
            if is_error and baseline.error_rate < ERROR_RATE_SPIKE:
                warnings.append(
                    f"error_rate_spike: error response when baseline error rate "
                    f"is {baseline.error_rate:.1%}"
                )
                scores.append(0.5)

            # Check unexpected keys
            if isinstance(response, dict):
                response_keys = set(response.keys())
                known_keys = set(baseline.known_keys)
                unexpected = response_keys - known_keys
                if unexpected and known_keys:
                    warnings.append(
                        f"unexpected_keys: {unexpected} not seen in previous responses"
                    )
                    scores.append(0.3)

        # Update baseline
        self._update_baseline(tool_name, response_size, duration_ms, is_error, response)

        score = max(scores) if scores else 0.0
        return AnomalyResult(score=score, warnings=warnings)

    def get_stats(self) -> dict[str, dict]:
        """Return current baseline statistics for all tools."""
        return {
            name: {
                "call_count": b.call_count,
                "avg_response_size": round(b.avg_size, 1),
                "avg_duration_ms": round(b.avg_duration, 1),
                "error_rate": round(b.error_rate, 3),
                "known_keys": b.known_keys,
            }
            for name, b in self.baselines.items()
        }

    def _update_baseline(
        self,
        tool_name: str,
        response_size: int,
        duration_ms: float,
        is_error: bool,
        response: Any,
    ) -> None:
        if tool_name not in self.baselines:
            self.baselines[tool_name] = ToolBaseline()

        b = self.baselines[tool_name]
        b.call_count += 1
        b.total_response_size += response_size
        b.total_duration_ms += duration_ms
        b.size_sum_sq += response_size ** 2
        b.duration_sum_sq += duration_ms ** 2

        if is_error:
            b.error_count += 1

        if isinstance(response, dict):
            for key in response.keys():
                if key not in b.known_keys:
                    b.known_keys.append(key)

        self._save_baselines()

    def _is_error_response(self, response: Any) -> bool:
        if isinstance(response, dict):
            if response.get("error"):
                return True
            if response.get("status") in ("error", "failed"):
                return True
        return False

    def _load_baselines(self) -> None:
        path = Path(self.baselines_path)
        if path.exists():
            try:
                data = json.loads(path.read_text())
                self.baselines = {
                    name: ToolBaseline.from_dict(bl)
                    for name, bl in data.items()
                }
            except (json.JSONDecodeError, KeyError):
                self.baselines = {}

    def _save_baselines(self) -> None:
        path = Path(self.baselines_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        data = {name: bl.to_dict() for name, bl in self.baselines.items()}
        path.write_text(json.dumps(data, indent=2))

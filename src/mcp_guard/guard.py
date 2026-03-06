"""Main MCPGuard orchestrator — combines sanitization and anomaly detection."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable

from mcp_guard.sanitizer import Sanitizer, ValidationResult
from mcp_guard.anomaly import AnomalyDetector, AnomalyResult


@dataclass
class GuardResult:
    """Combined result from pre-call and post-call checks."""

    allowed: bool
    validation: ValidationResult | None = None
    anomaly: AnomalyResult | None = None
    response: Any = None

    @property
    def warnings(self) -> list[str]:
        warnings = []
        if self.validation and self.validation.violations:
            warnings.extend(self.validation.violations)
        if self.anomaly and self.anomaly.warnings:
            warnings.extend(self.anomaly.warnings)
        return warnings


class MCPGuard:
    """Security guard for MCP tool calls.

    Orchestrates input sanitization and response anomaly detection.
    """

    def __init__(self, config: dict[str, Any] | None = None):
        """
        Args:
            config: Optional configuration dict with keys:
                - custom_rules: list of (pattern, description) tuples
                - allowlist: dict of tool_name -> list of allowed values
                - disabled_checks: list of check names to skip
                - baselines_path: path to baselines JSON file
                - block_on_violation: if True (default), block unsafe calls in wrap()
        """
        config = config or {}
        self.block_on_violation = config.get("block_on_violation", True)

        self.sanitizer = Sanitizer(
            custom_rules=config.get("custom_rules"),
            allowlist=config.get("allowlist"),
            disabled_checks=config.get("disabled_checks"),
        )
        self.anomaly_detector = AnomalyDetector(
            baselines_path=config.get("baselines_path"),
        )

    def check_request(self, tool_name: str, params: dict[str, Any]) -> ValidationResult:
        """Validate tool parameters before execution.

        Args:
            tool_name: The MCP tool being called.
            params: The parameters to validate.

        Returns:
            ValidationResult with safety assessment.
        """
        return self.sanitizer.validate(tool_name, params)

    def check_response(
        self,
        tool_name: str,
        params: dict[str, Any],
        response: Any,
        duration_ms: float,
    ) -> AnomalyResult:
        """Check a tool response for anomalies.

        Args:
            tool_name: The MCP tool that was called.
            params: The parameters passed to the tool.
            response: The tool's response.
            duration_ms: Call duration in milliseconds.

        Returns:
            AnomalyResult with anomaly score and warnings.
        """
        return self.anomaly_detector.check(tool_name, params, response, duration_ms)

    def wrap(
        self,
        tool_name: str,
        params: dict[str, Any],
        execute_fn: Callable[..., Any],
    ) -> GuardResult:
        """Wrap an MCP tool call with security checks.

        Validates inputs, executes the call if safe, then checks the response.

        Args:
            tool_name: The MCP tool to call.
            params: The parameters to pass.
            execute_fn: Callable that executes the actual tool call.
                Called as execute_fn(tool_name, params).

        Returns:
            GuardResult with validation, anomaly, and response data.
        """
        # Pre-call validation
        validation = self.check_request(tool_name, params)

        if not validation.safe and self.block_on_violation:
            return GuardResult(
                allowed=False,
                validation=validation,
            )

        # Execute the call
        start = time.monotonic()
        try:
            response = execute_fn(tool_name, params)
        except Exception as e:
            duration_ms = (time.monotonic() - start) * 1000
            error_response = {"error": str(e)}
            anomaly = self.check_response(tool_name, params, error_response, duration_ms)
            return GuardResult(
                allowed=True,
                validation=validation,
                anomaly=anomaly,
                response=error_response,
            )

        duration_ms = (time.monotonic() - start) * 1000

        # Post-call anomaly check
        anomaly = self.check_response(tool_name, params, response, duration_ms)

        return GuardResult(
            allowed=True,
            validation=validation,
            anomaly=anomaly,
            response=response,
        )

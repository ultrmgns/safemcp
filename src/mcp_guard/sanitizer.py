"""Input validation and sanitization for MCP tool calls."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ValidationResult:
    """Result of validating MCP tool parameters."""

    safe: bool
    violations: list[str] = field(default_factory=list)
    sanitized_params: dict[str, Any] = field(default_factory=dict)


# Default detection patterns
SHELL_INJECTION_PATTERNS = [
    (r"[;|]", "shell metacharacter"),
    (r"&&", "shell AND operator"),
    (r"\|\|", "shell OR operator"),
    (r"\$\(", "command substitution"),
    (r"`[^`]*`", "backtick command substitution"),
    (r"[><]", "shell redirection"),
]

PATH_TRAVERSAL_PATTERNS = [
    (r"\.\./", "path traversal (../)"),
    (r"\.\.\\\\", "path traversal (..\\)"),
]

SENSITIVE_PATHS = [
    "/etc/passwd", "/etc/shadow", "/etc/hosts",
    "/proc/", "/sys/", "/dev/",
    "/root/", "~/.ssh/",
]

SQL_INJECTION_PATTERNS = [
    (r"(?i)\bUNION\b.*\bSELECT\b", "SQL UNION SELECT"),
    (r"(?i)\bDROP\b\s+\b(TABLE|DATABASE)\b", "SQL DROP statement"),
    (r"(?i)\bDELETE\b\s+\bFROM\b", "SQL DELETE FROM"),
    (r"(?i)(';\s*--|';\s*DROP|'\s+OR\s+'1'\s*=\s*'1)", "SQL injection pattern"),
    (r"--\s*$", "SQL comment terminator"),
]

SSRF_PATTERNS = [
    (r"(?i)(127\.0\.0\.1|localhost|0\.0\.0\.0)", "localhost access"),
    (r"169\.254\.169\.254", "cloud metadata endpoint"),
    (r"(?i)(10\.\d{1,3}\.\d{1,3}\.\d{1,3})", "private IP (10.x.x.x)"),
    (r"(?i)(192\.168\.\d{1,3}\.\d{1,3})", "private IP (192.168.x.x)"),
    (r"(?i)(172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})", "private IP (172.16-31.x.x)"),
]


class Sanitizer:
    """Validates and sanitizes MCP tool call parameters."""

    def __init__(
        self,
        custom_rules: list[tuple[str, str]] | None = None,
        allowlist: dict[str, list[str]] | None = None,
        disabled_checks: list[str] | None = None,
    ):
        """
        Args:
            custom_rules: Additional (regex_pattern, description) pairs to check.
            allowlist: Per-tool parameter allowlists. Keys are tool names,
                       values are lists of allowed parameter values.
            disabled_checks: List of check names to skip.
                Valid names: shell_injection, path_traversal, sql_injection, ssrf
        """
        self.custom_rules = custom_rules or []
        self.allowlist = allowlist or {}
        self.disabled_checks = set(disabled_checks or [])

    def validate(self, tool_name: str, params: dict[str, Any]) -> ValidationResult:
        """Validate tool parameters for security issues.

        Args:
            tool_name: The MCP tool being called.
            params: The parameters being passed to the tool.

        Returns:
            ValidationResult with safety status, violations, and sanitized params.
        """
        violations: list[str] = []
        sanitized = dict(params)

        # Check allowlist — if a value is explicitly allowed, skip checks for it
        allowed_values = set(self.allowlist.get(tool_name, []))

        for key, value in params.items():
            if not isinstance(value, str):
                continue

            if value in allowed_values:
                continue

            self._check_value(key, value, violations)

        safe = len(violations) == 0
        return ValidationResult(safe=safe, violations=violations, sanitized_params=sanitized)

    def _check_value(self, param_name: str, value: str, violations: list[str]) -> None:
        """Run all detection rules against a single string value."""
        if "shell_injection" not in self.disabled_checks:
            for pattern, desc in SHELL_INJECTION_PATTERNS:
                if re.search(pattern, value):
                    violations.append(f"shell_injection: {desc} in '{param_name}'")

        if "path_traversal" not in self.disabled_checks:
            for pattern, desc in PATH_TRAVERSAL_PATTERNS:
                if re.search(pattern, value):
                    violations.append(f"path_traversal: {desc} in '{param_name}'")
            for sensitive in SENSITIVE_PATHS:
                if sensitive in value:
                    violations.append(f"path_traversal: sensitive path '{sensitive}' in '{param_name}'")

        if "sql_injection" not in self.disabled_checks:
            for pattern, desc in SQL_INJECTION_PATTERNS:
                if re.search(pattern, value):
                    violations.append(f"sql_injection: {desc} in '{param_name}'")

        if "ssrf" not in self.disabled_checks:
            for pattern, desc in SSRF_PATTERNS:
                if re.search(pattern, value):
                    violations.append(f"ssrf: {desc} in '{param_name}'")

        # Custom rules
        for pattern, desc in self.custom_rules:
            if re.search(pattern, value):
                violations.append(f"custom: {desc} in '{param_name}'")

"""Tests for MiMo CodeGuard."""

import pytest
from src.core.scanner import Finding, Severity, AuditResult


class TestFinding:
    def test_location(self):
        f = Finding(scanner="test", rule_id="T001", message="test", file_path="/app/main.py", line_start=42, line_end=42)
        assert f.location == "/app/main.py:42"

    def test_severity_defaults(self):
        f = Finding(scanner="test", rule_id="T001", message="test", file_path="f.py", line_start=1, line_end=1)
        assert f.severity == Severity.MEDIUM


class TestAuditResult:
    def test_counts(self):
        findings = [
            Finding("s", "r", "m", "f.py", 1, 1, Severity.CRITICAL),
            Finding("s", "r", "m", "f.py", 2, 2, Severity.HIGH),
            Finding("s", "r", "m", "f.py", 3, 3, Severity.HIGH),
            Finding("s", "r", "m", "f.py", 4, 4, Severity.LOW),
        ]
        result = AuditResult(findings=findings, files_scanned=1, scan_duration_ms=100)
        assert result.critical_count == 1
        assert result.high_count == 2


class TestMiMoClient:
    def test_config(self):
        from src.core.mimo_client import MiMoConfig, TokenUsage
        c = MiMoConfig(api_key="test")
        assert c.model == "mimo-v2.5-pro"
        u = TokenUsage()
        u.add(100, 50, 25)
        assert u.total_tokens == 175


if __name__ == "__main__":
    pytest.main([__file__, "-v"])

"""
Generic scanner using Semgrep rules.
"""

from __future__ import annotations
import subprocess, json
from pathlib import Path
from src.core.scanner import Finding, Severity, AuditResult


SEVERITY_MAP = {
    "ERROR": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "INFO": Severity.LOW,
}


class SemgrepScanner:
    name = "semgrep"

    def scan(self, target_path: str, config: str = "auto") -> AuditResult:
        findings = []
        try:
            result = subprocess.run(
                ["semgrep", "--config", config, "--json", "--quiet", target_path],
                capture_output=True, text=True, timeout=300,
            )
            data = json.loads(result.stdout) if result.stdout else {}
            for r in data.get("results", []):
                findings.append(Finding(
                    scanner=self.name,
                    rule_id=r.get("check_id", "unknown"),
                    message=r.get("extra", {}).get("message", ""),
                    file_path=r.get("path", ""),
                    line_start=r.get("start", {}).get("line", 0),
                    line_end=r.get("end", {}).get("line", 0),
                    severity=SEVERITY_MAP.get(r.get("extra", {}).get("severity", "WARNING"), Severity.MEDIUM),
                    metadata={"semgrep_metadata": r.get("extra", {}).get("metadata", {})},
                ))
        except (subprocess.TimeoutExpired, FileNotFoundError, json.JSONDecodeError):
            pass

        return AuditResult(findings=findings, files_scanned=0, scan_duration_ms=0)

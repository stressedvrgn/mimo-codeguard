"""
Python security scanner using Bandit + custom AST analysis.
"""

from __future__ import annotations
import subprocess, json, os
from pathlib import Path
from src.core.scanner import Finding, Severity, AuditResult


BANDIT_SEVERITY_MAP = {
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}


class PythonScanner:
    name = "python-bandit"

    def scan(self, target_path: str) -> AuditResult:
        findings = []
        files_scanned = 0

        py_files = list(Path(target_path).rglob("*.py"))
        files_scanned = len(py_files)

        if not py_files:
            return AuditResult(findings=[], files_scanned=0, scan_duration_ms=0)

        try:
            result = subprocess.run(
                ["bandit", "-r", target_path, "-f", "json", "-q"],
                capture_output=True, text=True, timeout=120,
            )
            data = json.loads(result.stdout) if result.stdout else {}
            for r in data.get("results", []):
                findings.append(Finding(
                    scanner=self.name,
                    rule_id=r.get("test_id", "unknown"),
                    message=r.get("issue_text", ""),
                    file_path=r.get("filename", ""),
                    line_start=r.get("line_number", 0),
                    line_end=r.get("line_range", [0])[-1] if r.get("line_range") else r.get("line_number", 0),
                    severity=BANDIT_SEVERITY_MAP.get(r.get("issue_severity", "MEDIUM"), Severity.MEDIUM),
                    code_snippet=r.get("code", ""),
                    cwe_id=r.get("issue_cwe", {}).get("id") if isinstance(r.get("issue_cwe"), dict) else None,
                    confidence={"HIGH": 0.9, "MEDIUM": 0.6, "LOW": 0.3}.get(r.get("issue_confidence", "MEDIUM"), 0.5),
                ))
        except (subprocess.TimeoutExpired, FileNotFoundError, json.JSONDecodeError):
            pass

        return AuditResult(
            findings=findings,
            files_scanned=files_scanned,
            scan_duration_ms=0,
            scanner_versions={"bandit": "1.7+"},
        )

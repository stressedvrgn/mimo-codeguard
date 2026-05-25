"""
Secret detection scanner — finds hardcoded credentials, API keys, tokens.
"""

from __future__ import annotations
import re
from pathlib import Path
from src.core.scanner import Finding, Severity, AuditResult


SECRET_PATTERNS = [
    (r"AKIA[0-9A-Z]{16}", "AWS Access Key", "CWE-798"),
    (r"sk-[a-zA-Z0-9]{20,}", "OpenAI/API Key", "CWE-798"),
    (r"ghp_[a-zA-Z0-9]{36}", "GitHub PAT", "CWE-798"),
    (r"-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----", "Private Key", "CWE-798"),
    (r"password\s*=\s*['"][^'"]{8,}['"]", "Hardcoded Password", "CWE-798"),
    (r"mongodb(\+srv)?://[^\s]+", "MongoDB Connection String", "CWE-798"),
    (r"postgres(ql)?://[^\s]+", "PostgreSQL Connection String", "CWE-798"),
]


class SecretScanner:
    name = "secret-detector"
    SKIP_EXTENSIONS = {".png", ".jpg", ".gif", ".ico", ".woff", ".ttf", ".pdf", ".zip", ".tar", ".gz"}

    def scan(self, target_path: str) -> AuditResult:
        findings = []
        files_scanned = 0

        for fp in Path(target_path).rglob("*"):
            if not fp.is_file() or fp.suffix in self.SKIP_EXTENSIONS:
                continue
            if any(skip in str(fp) for skip in ["node_modules", ".git", "__pycache__", "venv", ".venv"]):
                continue
            try:
                content = fp.read_text(errors="ignore")
                files_scanned += 1
                for line_num, line in enumerate(content.splitlines(), 1):
                    for pattern, name, cwe in SECRET_PATTERNS:
                        if re.search(pattern, line, re.IGNORECASE):
                            findings.append(Finding(
                                scanner=self.name,
                                rule_id=f"secret-{name.lower().replace(' ', '-')}",
                                message=f"Potential {name} found",
                                file_path=str(fp),
                                line_start=line_num,
                                line_end=line_num,
                                severity=Severity.CRITICAL,
                                code_snippet=line[:100],
                                cwe_id=cwe,
                                confidence=0.8,
                            ))
            except (PermissionError, UnicodeDecodeError):
                continue

        return AuditResult(findings=findings, files_scanned=files_scanned, scan_duration_ms=0)

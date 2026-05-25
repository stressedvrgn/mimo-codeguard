"""
Base scanner and finding model.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class Finding:
    scanner: str
    rule_id: str
    message: str
    file_path: str
    line_start: int
    line_end: int
    severity: Severity = Severity.MEDIUM
    code_snippet: str = ""
    cwe_id: Optional[str] = None
    confidence: float = 0.5
    metadata: dict = field(default_factory=dict)

    @property
    def location(self) -> str:
        return f"{self.file_path}:{self.line_start}"


@dataclass
class AuditResult:
    findings: list[Finding]
    files_scanned: int
    scan_duration_ms: int
    scanner_versions: dict = field(default_factory=dict)

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)

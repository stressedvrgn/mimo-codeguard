"""
MiMo V2.5 Analyzer — context-aware vulnerability assessment.
Uses MiMo reasoning to eliminate false positives and classify real threats.
"""

from __future__ import annotations
import json
from pathlib import Path
from typing import Optional
from src.core.scanner import Finding, Severity
from src.core.mimo_client import MiMoClient


ANALYSIS_SYSTEM = """You are a senior application security engineer analyzing code vulnerabilities.

For each finding, determine:
1. Is this a TRUE POSITIVE or FALSE POSITIVE?
2. What is the REAL severity (Critical/High/Medium/Low/Info)?
3. Is it exploitable in this specific context?
4. What is the attack vector?
5. What is the business impact?

Consider:
- The surrounding code context (not just the flagged line)
- Framework-specific patterns (e.g., Django ORM auto-escapes, Express needs manual escaping)
- Whether the "vulnerable" code is actually reachable by user input
- Whether existing mitigations (WAF, input validation) already protect against it

Be precise. False positives waste engineering time.

Output JSON: {
  "is_true_positive": bool,
  "real_severity": "critical|high|medium|low|info",
  "exploitability": "easy|moderate|difficult|not_exploitable",
  "attack_vector": "string",
  "business_impact": "string",
  "reasoning": "string",
  "confidence": float
}"""


class MiMoAnalyzer:
    def __init__(self, mimo: MiMoClient):
        self.mimo = mimo

    async def analyze_finding(self, finding: Finding, file_content: Optional[str] = None) -> dict:
        """Analyze a single finding with MiMo V2.5 reasoning."""
        if file_content is None:
            try:
                file_content = Path(finding.file_path).read_text(errors="ignore")[:5000]
            except (FileNotFoundError, PermissionError):
                file_content = "(file not accessible)"

        # Extract context around the finding
        lines = file_content.splitlines()
        start = max(0, finding.line_start - 10)
        end = min(len(lines), finding.line_end + 10)
        context = "\n".join(f"{i+1:4d} | {lines[i]}" for i in range(start, end))

        prompt = f"""Analyze this security finding:

**Scanner**: {finding.scanner}
**Rule**: {finding.rule_id}
**Message**: {finding.message}
**File**: {finding.file_path}
**Lines**: {finding.line_start}-{finding.line_end}
**CWE**: {finding.cwe_id or "N/A"}
**Scanner Confidence**: {finding.confidence}

**Code Context** (lines {start+1}-{end}):
```
{context}
```

Is this a true positive? What is the real severity and exploitability?"""

        return await self.mimo.structured(
            prompt,
            schema={
                "is_true_positive": "bool",
                "real_severity": "string",
                "exploitability": "string",
                "attack_vector": "string",
                "business_impact": "string",
                "reasoning": "string",
                "confidence": "float",
            },
            system=ANALYSIS_SYSTEM,
        )

    async def batch_analyze(self, findings: list[Finding], max_concurrent: int = 5) -> list[dict]:
        """Analyze multiple findings concurrently."""
        import asyncio
        semaphore = asyncio.Semaphore(max_concurrent)

        async def _analyze(finding: Finding) -> dict:
            async with semaphore:
                try:
                    return await self.analyze_finding(finding)
                except Exception as e:
                    return {"is_true_positive": True, "real_severity": finding.severity.value,
                            "reasoning": f"Analysis failed: {e}", "confidence": 0.3}

        return await asyncio.gather(*[_analyze(f) for f in findings])

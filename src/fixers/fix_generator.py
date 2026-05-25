"""
MiMo V2.5 Fix Generator — generates patches for confirmed vulnerabilities.
"""

from __future__ import annotations
from pathlib import Path
from typing import Optional
from src.core.scanner import Finding
from src.core.mimo_client import MiMoClient


FIX_SYSTEM = """You are a security engineer generating code fixes.

For each vulnerability:
1. Generate the MINIMAL patch that fixes the issue
2. Do NOT change unrelated code
3. Preserve existing functionality
4. Follow the project's coding style
5. Add a comment explaining the security fix

Output JSON: {
  "fix_description": "human-readable explanation",
  "patch_type": "replace|insert|delete",
  "original_lines": "the vulnerable code",
  "fixed_lines": "the secure replacement",
  "explanation": "technical explanation for the PR description",
  "test_suggestion": "how to verify this fix works"
}"""


class FixGenerator:
    def __init__(self, mimo: MiMoClient):
        self.mimo = mimo

    async def generate_fix(self, finding: Finding, analysis: dict,
                           file_content: Optional[str] = None) -> dict:
        """Generate a fix for a confirmed vulnerability."""
        if file_content is None:
            try:
                file_content = Path(finding.file_path).read_text(errors="ignore")
            except (FileNotFoundError, PermissionError):
                return {"error": "Could not read file"}

        lines = file_content.splitlines()
        start = max(0, finding.line_start - 5)
        end = min(len(lines), finding.line_end + 5)
        context = "\n".join(f"{i+1:4d} | {lines[i]}" for i in range(start, end))

        prompt = f"""Generate a security fix for this vulnerability:

**Finding**: {finding.message}
**File**: {finding.file_path}
**Lines**: {finding.line_start}-{finding.line_end}
**Severity**: {analysis.get("real_severity", "unknown")}
**Attack Vector**: {analysis.get("attack_vector", "unknown")}

**Code Context**:
```
{context}
```

Generate the minimal fix that resolves this vulnerability."""

        return await self.mimo.structured(
            prompt,
            schema={
                "fix_description": "string",
                "patch_type": "string",
                "original_lines": "string",
                "fixed_lines": "string",
                "explanation": "string",
                "test_suggestion": "string",
            },
            system=FIX_SYSTEM,
        )

    async def apply_fix(self, finding: Finding, fix: dict) -> bool:
        """Apply a generated fix to the source file."""
        try:
            path = Path(finding.file_path)
            content = path.read_text()
            original = fix.get("original_lines", "")
            fixed = fix.get("fixed_lines", "")
            if original and fixed and original in content:
                path.write_text(content.replace(original, fixed, 1))
                return True
            return False
        except Exception:
            return False

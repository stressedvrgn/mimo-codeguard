"""
MiMo CodeGuard — Main Entry Point

AI-Powered Code Security Auditor powered by Xiaomi MiMo V2.5.

Usage:
    python -m src.main /path/to/repo
    python -m src.main /path/to/repo --fix
    python -m src.main /path/to/repo --fix --pr
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from pathlib import Path

from dotenv import load_dotenv
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn

from src.core.mimo_client import MiMoClient
from src.core.scanner import Finding, Severity, AuditResult
from src.scanners.python_scanner import PythonScanner
from src.scanners.semgrep_scanner import SemgrepScanner
from src.scanners.secret_scanner import SecretScanner
from src.analyzers.mimo_analyzer import MiMoAnalyzer
from src.fixers.fix_generator import FixGenerator

console = Console()


class CodeGuard:
    """Main orchestrator for code security auditing."""

    def __init__(self):
        load_dotenv(Path(__file__).parent.parent / "config" / ".env")
        self.mimo = MiMoClient()
        self.analyzer = MiMoAnalyzer(self.mimo)
        self.fixer = FixGenerator(self.mimo)

        self.scanners = [
            PythonScanner(),
            SemgrepScanner(),
            SecretScanner(),
        ]

    async def audit(self, target_path: str, auto_fix: bool = False) -> dict:
        """Run full security audit on a codebase."""
        start = time.time()
        target = Path(target_path).resolve()

        console.print(Panel(
            f"[bold cyan]MiMo CodeGuard[/bold cyan]\n"
            f"Target: {target}\n"
            f"Scanners: {', '.join(s.name for s in self.scanners)}",
            title="🛡️ Security Audit",
            border_style="cyan",
        ))

        # Phase 1: Scan
        console.print("\n[yellow]Phase 1: Scanning...[/yellow]")
        all_findings = []
        total_files = 0

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            console=console,
        ) as progress:
            for scanner in self.scanners:
                task = progress.add_task(f"Running {scanner.name}...", total=None)
                result = scanner.scan(str(target))
                all_findings.extend(result.findings)
                total_files = max(total_files, result.files_scanned)
                progress.update(task, completed=1, total=1,
                              description=f"{scanner.name}: {len(result.findings)} findings")

        console.print(f"\n  Found [bold]{len(all_findings)}[/bold] raw findings across {total_files} files")

        if not all_findings:
            console.print("[green]✅ No vulnerabilities found![/green]")
            return {"findings": 0, "elapsed": time.time() - start}

        # Phase 2: MiMo Analysis
        console.print("\n[yellow]Phase 2: MiMo V2.5 Analysis (eliminating false positives)...[/yellow]")
        analyses = await self.analyzer.batch_analyze(all_findings)

        # Filter true positives
        confirmed = []
        false_positives = 0
        for finding, analysis in zip(all_findings, analyses):
            if analysis.get("is_true_positive", True):
                # Update severity from MiMo analysis
                real_sev = analysis.get("real_severity", "").upper()
                if real_sev in Severity.__members__:
                    finding.severity = Severity[real_sev]
                confirmed.append((finding, analysis))
            else:
                false_positives += 1

        console.print(f"  Confirmed: [bold red]{len(confirmed)}[/bold red] | "
                      f"False positives: [dim]{false_positives}[/dim] "
                      f"([green]{false_positives/(len(all_findings))*100:.0f}% eliminated[/green])")

        # Phase 3: Fix Generation
        fixes = []
        if auto_fix and confirmed:
            console.print("\n[yellow]Phase 3: Generating fixes...[/yellow]")
            for finding, analysis in confirmed:
                if finding.severity in (Severity.CRITICAL, Severity.HIGH):
                    fix = await self.fixer.generate_fix(finding, analysis)
                    fixes.append((finding, fix))
                    console.print(f"  ✍️  Fix generated for {finding.location}")

        # Show results
        elapsed = time.time() - start
        self._show_results(confirmed, false_positives, fixes, elapsed)

        return {
            "total_findings": len(all_findings),
            "confirmed": len(confirmed),
            "false_positives": false_positives,
            "fixes_generated": len(fixes),
            "elapsed_seconds": round(elapsed, 2),
            "token_usage": {
                "total": self.mimo.usage.total_tokens,
                "calls": self.mimo.usage.calls,
            },
        }

    def _show_results(self, confirmed, false_positives, fixes, elapsed):
        """Display audit results."""
        table = Table(title="🛡️ Audit Results", show_header=True)
        table.add_column("Severity", style="bold")
        table.add_column("Count", justify="right")
        table.add_column("Examples")

        for sev in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]:
            findings = [(f, a) for f, a in confirmed if f.severity == sev]
            if findings:
                color = {"CRITICAL": "red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "dim"}[sev.name]
                examples = ", ".join(f.file_path.split("/")[-1] + f":{f.line_start}" for f, _ in findings[:3])
                table.add_row(f"[{color}]{sev.name}[/{color}]", str(len(findings)), examples)

        console.print(table)

        # Summary
        summary_table = Table(title="📊 Summary", show_header=False)
        summary_table.add_column("Metric", style="cyan")
        summary_table.add_column("Value", style="green")
        summary_table.add_row("Total Findings", str(len(confirmed) + false_positives))
        summary_table.add_row("Confirmed Vulnerabilities", str(len(confirmed)))
        summary_table.add_row("False Positives Eliminated", f"{false_positives} ({false_positives/(len(confirmed)+false_positives)*100:.0f}%)")
        summary_table.add_row("Fixes Generated", str(len(fixes)))
        summary_table.add_row("Time Elapsed", f"{elapsed:.1f}s")
        summary_table.add_row("MiMo API Calls", str(self.mimo.usage.calls))
        summary_table.add_row("Total Tokens", f"{self.mimo.usage.total_tokens:,}")
        console.print(summary_table)


async def main():
    import argparse
    parser = argparse.ArgumentParser(description="MiMo CodeGuard — AI Security Auditor")
    parser.add_argument("path", help="Path to code repository")
    parser.add_argument("--fix", action="store_true", help="Auto-generate fixes")
    parser.add_argument("--pr", action="store_true", help="Submit fixes as GitHub PR")
    args = parser.parse_args()

    guard = CodeGuard()
    result = await guard.audit(args.path, auto_fix=args.fix)
    console.print(f"\n[dim]{json.dumps(result, indent=2)}[/dim]")


if __name__ == "__main__":
    asyncio.run(main())

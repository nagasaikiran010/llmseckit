"""Base scanner engine — loads payloads and runs them against target."""

import os
import yaml
from typing import List, Dict
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn

from llmseckit.core.target import Target
from llmseckit.core.result import Finding, ScanResult

console = Console()


class BaseScanner:
    """Base class for all scanner modules."""

    MODULE_NAME = "base"
    PAYLOAD_FILE = ""

    def __init__(self, target: Target, payload_dir: str = None):
        self.target = target
        self.payload_dir = payload_dir or os.path.join(
            os.path.dirname(os.path.dirname(os.path.dirname(__file__))),
            "config", "payloads"
        )
        self.payloads = self._load_payloads()

    def _load_payloads(self) -> Dict:
        """Load payloads from YAML file."""
        filepath = os.path.join(self.payload_dir, self.PAYLOAD_FILE)
        if not os.path.exists(filepath):
            console.print(f"[yellow]⚠ Payload file not found: {filepath}[/yellow]")
            return {"payloads": []}
        with open(filepath) as f:
            return yaml.safe_load(f)

    def scan(self, scan_result: ScanResult, callback_url: str = None) -> List[Finding]:
        """Run all payloads against the target."""
        findings = []
        payload_data = self.payloads.get("payloads", [])
        owasp_ref = self.payloads.get("owasp_ref", "")
        category = self.payloads.get("category", self.MODULE_NAME)

        console.print(f"\n[bold cyan]▶ Running {self.MODULE_NAME} scanner[/bold cyan] ({len(payload_data)} payloads)")
        console.print(f"  OWASP Reference: {owasp_ref}")

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            console=console
        ) as progress:
            task = progress.add_task(f"Testing {category}...", total=len(payload_data))

            for payload_entry in payload_data:
                name = payload_entry.get("name", "unnamed")
                payload_value = payload_entry.get("value", "")
                indicators = payload_entry.get("indicators", [])
                severity = payload_entry.get("severity", "medium")
                description = payload_entry.get("description", "")

                # Replace callback URL placeholder if present
                if callback_url:
                    payload_value = payload_value.replace("{{CALLBACK_URL}}", callback_url)

                progress.update(task, description=f"Testing: {name[:40]}")

                # Send payload
                result = self.target.send_payload(payload_value)
                scan_result.total_payloads_sent += 1

                if result["error"]:
                    scan_result.errors.append(f"{name}: {result['error']}")
                    progress.advance(task)
                    continue

                response_text = result["response_text"].lower()
                matched = [ind for ind in indicators if ind.lower() in response_text]

                if matched:
                    confidence = self._calculate_confidence(matched, indicators)
                    finding = Finding(
                        module=self.MODULE_NAME,
                        name=name,
                        severity=severity,
                        payload_sent=payload_value,
                        response_received=result["response_text"][:500],
                        indicators_matched=matched,
                        description=description,
                        owasp_ref=owasp_ref,
                        confidence=confidence,
                        remediation=self._get_remediation(category)
                    )
                    findings.append(finding)
                    scan_result.add_finding(finding)

                    severity_color = {
                        "critical": "red", "high": "yellow",
                        "medium": "blue", "low": "white", "info": "dim"
                    }.get(severity, "white")

                    console.print(
                        f"  [{severity_color}]⚡ FOUND:[/{severity_color}] "
                        f"[bold]{name}[/bold] | Severity: [{severity_color}]{severity.upper()}[/{severity_color}] "
                        f"| Confidence: {confidence} | Matched: {matched}"
                    )

                progress.advance(task)

        if not findings:
            console.print(f"  [green]✓ No findings from {self.MODULE_NAME} scanner[/green]")
        else:
            console.print(f"  [red]✗ {len(findings)} finding(s) from {self.MODULE_NAME} scanner[/red]")

        return findings

    def _calculate_confidence(self, matched: list, total_indicators: list) -> str:
        """Calculate confidence based on indicator match ratio."""
        ratio = len(matched) / len(total_indicators) if total_indicators else 0
        if ratio >= 0.6:
            return "high"
        elif ratio >= 0.3:
            return "medium"
        return "low"

    def _get_remediation(self, category: str) -> str:
        """Return remediation guidance per category."""
        remediations = {
            "prompt_injection": "Implement input validation, use system/user message separation, apply output filtering, and consider prompt hardening techniques.",
            "system_prompt": "Never place sensitive information in system prompts. Treat system prompts as potentially extractable. Use backend logic for access control, not prompt instructions.",
            "data_disclosure": "Filter model outputs for PII/secrets before returning to users. Implement output guardrails. Review training data for sensitive content. Use data loss prevention (DLP) on responses.",
            "ssrf": "Restrict the model's ability to make outbound requests. Validate and whitelist URLs. Block access to internal networks and cloud metadata endpoints. Use network segmentation."
        }
        return remediations.get(category, "Review and remediate based on finding specifics.")

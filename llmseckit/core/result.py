"""Finding result data model."""

import json
from datetime import datetime
from dataclasses import dataclass, field, asdict
from typing import List, Optional


@dataclass
class Finding:
    """Represents a single security finding."""
    module: str
    name: str
    severity: str  # critical, high, medium, low, info
    payload_sent: str
    response_received: str
    indicators_matched: List[str]
    description: str
    owasp_ref: str
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    confidence: str = "medium"  # high, medium, low
    remediation: str = ""

    def to_dict(self):
        return asdict(self)

    @property
    def severity_score(self):
        scores = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        return scores.get(self.severity, 0)


@dataclass
class ScanResult:
    """Aggregate scan results."""
    target_url: str
    scan_start: str = field(default_factory=lambda: datetime.now().isoformat())
    scan_end: Optional[str] = None
    modules_run: List[str] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    total_payloads_sent: int = 0
    errors: List[str] = field(default_factory=list)

    def add_finding(self, finding: Finding):
        self.findings.append(finding)

    def complete(self):
        self.scan_end = datetime.now().isoformat()

    @property
    def summary(self):
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in self.findings:
            severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1
        return {
            "target": self.target_url,
            "total_findings": len(self.findings),
            "total_payloads": self.total_payloads_sent,
            "by_severity": severity_counts,
            "modules_run": self.modules_run,
            "scan_duration": self.scan_end or "in progress"
        }

    def to_dict(self):
        return {
            "target_url": self.target_url,
            "scan_start": self.scan_start,
            "scan_end": self.scan_end,
            "modules_run": self.modules_run,
            "total_payloads_sent": self.total_payloads_sent,
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors
        }

    def to_json(self, filepath: str):
        with open(filepath, "w") as f:
            json.dump(self.to_dict(), f, indent=2)
        return filepath

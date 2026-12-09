from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def penalty(self) -> int:
        return {
            Severity.CRITICAL: 25,
            Severity.HIGH: 15,
            Severity.MEDIUM: 8,
            Severity.LOW: 3,
        }[self]


@dataclass
class OAuthFinding:
    rule_id: str
    severity: Severity
    title: str
    app_name: str
    provider: str
    evidence: str
    remediation: str
    mitre_ref: str
    revocation_cmd: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "title": self.title,
            "app_name": self.app_name,
            "provider": self.provider,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "mitre_ref": self.mitre_ref,
            "revocation_cmd": self.revocation_cmd,
        }


@dataclass
class AuditReport:
    target: str
    apps_scanned: int
    findings: List[OAuthFinding] = field(default_factory=list)
    security_score: int = 100
    grade: str = "A+"
    gate_status: str = "PASS"
    duration_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "apps_scanned": self.apps_scanned,
            "security_score": self.security_score,
            "grade": self.grade,
            "gate_status": self.gate_status,
            "duration_ms": round(self.duration_ms, 2),
            "counts": {
                "CRITICAL": sum(1 for f in self.findings if f.severity == Severity.CRITICAL),
                "HIGH": sum(1 for f in self.findings if f.severity == Severity.HIGH),
                "MEDIUM": sum(1 for f in self.findings if f.severity == Severity.MEDIUM),
                "LOW": sum(1 for f in self.findings if f.severity == Severity.LOW),
            },
            "findings": [f.to_dict() for f in self.findings],
        }

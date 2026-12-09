from typing import Dict, List
from loki_oauth.models import AuditReport, OAuthFinding, Severity


class RevocationPlaybookEngine:
    """Computes tenant OAuth security score, grade, release gate, and automated revocation playbook."""

    def build_report(
        self,
        target: str,
        apps_scanned: int,
        findings: List[OAuthFinding],
        duration_ms: float = 0.0,
    ) -> AuditReport:
        total_penalty = sum(f.severity.penalty for f in findings)
        score = max(0, 100 - total_penalty)
        grade = self._grade(score)
        has_critical = any(f.severity == Severity.CRITICAL for f in findings)
        gate_status = "BLOCKED" if (has_critical or score < 70) else "PASS"

        return AuditReport(
            target=target,
            apps_scanned=apps_scanned,
            findings=findings,
            security_score=score,
            grade=grade,
            gate_status=gate_status,
            duration_ms=duration_ms,
        )

    def generate_playbook(self, report: AuditReport) -> Dict[str, object]:
        seen_cmds = set()
        steps: List[Dict[str, str]] = []
        for idx, finding in enumerate(report.findings, start=1):
            cmd = finding.revocation_cmd.strip()
            if cmd and cmd not in seen_cmds:
                seen_cmds.add(cmd)
                steps.append(
                    {
                        "step": str(len(steps) + 1),
                        "rule_id": finding.rule_id,
                        "severity": finding.severity.value,
                        "app_name": finding.app_name,
                        "provider": finding.provider,
                        "command": cmd,
                        "mitre_ref": finding.mitre_ref,
                    }
                )
        return {
            "target": report.target,
            "security_score": report.security_score,
            "grade": report.grade,
            "gate_status": report.gate_status,
            "total_findings": len(report.findings),
            "revocation_steps": steps,
        }

    @staticmethod
    def _grade(score: int) -> str:
        if score >= 95:
            return "A+"
        if score >= 85:
            return "A"
        if score >= 75:
            return "B"
        if score >= 60:
            return "C"
        if score >= 40:
            return "D"
        return "F"

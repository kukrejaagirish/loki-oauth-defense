import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

from loki_oauth import __author__, __version__
from loki_oauth.engines.consent_auditor import ConsentPhishingAuditor
from loki_oauth.engines.revocation_playbook import RevocationPlaybookEngine
from loki_oauth.engines.shadow_ai_hunter import ShadowAIHunter
from loki_oauth.mcp_server import LokiMCPServer
from loki_oauth.models import AuditReport


BANNER = f"""
╔══════════════════════════════════════════════════════════════════════╗
║  L.O.K.I. v{__version__}  |  OAuth Consent Phishing & Shadow AI Defense       ║
║  Author: {__author__:<57}║
╚══════════════════════════════════════════════════════════════════════╝
""".strip("\n")


def _load_json(path: Path) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    return data if isinstance(data, list) else []


def run_tenant_scan(target_dir: Path) -> AuditReport:
    start = time.perf_counter()
    grants = _load_json(target_dir / "oauth_grants.json")
    inventory = _load_json(target_dir / "shadow_ai_inventory.json")

    consent_auditor = ConsentPhishingAuditor()
    shadow_hunter = ShadowAIHunter()
    playbook_engine = RevocationPlaybookEngine()

    findings = consent_auditor.audit(grants) + shadow_hunter.hunt(inventory)
    duration_ms = (time.perf_counter() - start) * 1000
    return playbook_engine.build_report(
        target=str(target_dir),
        apps_scanned=len(grants) + len(inventory),
        findings=findings,
        duration_ms=duration_ms,
    )


def _print_report(report: AuditReport) -> None:
    print(BANNER)
    print(f"\nTarget: {report.target}")
    print(
        f"Apps & Extensions Scanned: {report.apps_scanned} | "
        f"Score: {report.security_score}/100 (Grade {report.grade}) | "
        f"Gate: {report.gate_status} | Time: {report.duration_ms:.2f}ms"
    )
    if not report.findings:
        print("\n[OK] Zero illicit OAuth grants or Shadow AI risks detected.")
        return

    print(f"\nFindings ({len(report.findings)}):")
    for idx, f in enumerate(report.findings, start=1):
        print(f"  {idx}. [{f.severity.value}] {f.rule_id} - {f.title}")
        print(f"     App: {f.app_name} ({f.provider}) | MITRE: {f.mitre_ref}")
        print(f"     Evidence: {f.evidence}")
        print(f"     Action: {f.remediation}")


def _print_playbook(report: AuditReport) -> None:
    engine = RevocationPlaybookEngine()
    playbook = engine.generate_playbook(report)
    print(BANNER)
    print(
        f"\nRevocation Playbook for {playbook['target']} | "
        f"Gate: {playbook['gate_status']} | Steps: {len(playbook['revocation_steps'])}"
    )
    for step in playbook["revocation_steps"]:
        print(f"\n  Step {step['step']} [{step['severity']}] {step['rule_id']} ({step['app_name']})")
        print(f"    $ {step['command']}")


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="loki",
        description="L.O.K.I. - Autonomous OAuth Consent Phishing & Shadow AI Defense",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan tenant OAuth grants and Shadow AI inventory")
    scan_p.add_argument("target", help="Path to tenant export directory")
    scan_p.add_argument("--json", action="store_true", help="Output JSON report")

    pb_p = sub.add_parser("playbook", help="Generate automated token revocation playbook")
    pb_p.add_argument("target", help="Path to tenant export directory")
    pb_p.add_argument("--json", action="store_true", help="Output JSON playbook")

    sub.add_parser("mcp", help="Start JSON-RPC 2.0 MCP Security Server on stdio")

    args = parser.parse_args(argv)

    if args.command == "mcp":
        LokiMCPServer().serve_stdio()
        return 0

    target_dir = Path(args.target)
    if not target_dir.exists():
        print(f"Error: target directory not found: {target_dir}", file=sys.stderr)
        return 2

    report = run_tenant_scan(target_dir)

    if args.command == "scan":
        if args.json:
            print(json.dumps(report.to_dict(), indent=2))
        else:
            _print_report(report)
        return 1 if report.gate_status == "BLOCKED" else 0

    if args.command == "playbook":
        if args.json:
            pb = RevocationPlaybookEngine().generate_playbook(report)
            print(json.dumps(pb, indent=2))
        else:
            _print_playbook(report)
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

import json
import unittest
from pathlib import Path

from loki_oauth.cli import main, run_tenant_scan
from loki_oauth.engines.consent_auditor import ConsentPhishingAuditor
from loki_oauth.engines.revocation_playbook import RevocationPlaybookEngine
from loki_oauth.engines.shadow_ai_hunter import ShadowAIHunter
from loki_oauth.mcp_server import LokiMCPServer


SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"


class TestLokiOAuthDefense(unittest.TestCase):
    def test_consent_auditor_detects_phishing_and_escalation(self) -> None:
        grants = json.loads((SAMPLES_DIR / "compromised_tenant" / "oauth_grants.json").read_text())
        findings = ConsentPhishingAuditor().audit(grants)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("LOKI-OAUTH-001", rule_ids)
        self.assertIn("LOKI-OAUTH-002", rule_ids)
        self.assertIn("LOKI-OAUTH-003", rule_ids)
        self.assertIn("LOKI-OAUTH-004", rule_ids)

    def test_shadow_ai_hunter_detects_extensions_notetakers_and_dormant_tokens(self) -> None:
        inventory = json.loads((SAMPLES_DIR / "compromised_tenant" / "shadow_ai_inventory.json").read_text())
        findings = ShadowAIHunter().hunt(inventory)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("LOKI-SHAD-001", rule_ids)
        self.assertIn("LOKI-SHAD-002", rule_ids)
        self.assertIn("LOKI-SHAD-003", rule_ids)

    def test_compromised_vs_hardened_scoring_and_gates(self) -> None:
        compromised_report = run_tenant_scan(SAMPLES_DIR / "compromised_tenant")
        self.assertEqual(compromised_report.gate_status, "BLOCKED")
        self.assertEqual(compromised_report.grade, "F")
        self.assertEqual(compromised_report.security_score, 0)

        hardened_report = run_tenant_scan(SAMPLES_DIR / "hardened_tenant")
        self.assertEqual(hardened_report.gate_status, "PASS")
        self.assertEqual(hardened_report.grade, "A+")
        self.assertEqual(hardened_report.security_score, 100)
        self.assertEqual(len(hardened_report.findings), 0)

    def test_revocation_playbook_generation(self) -> None:
        report = run_tenant_scan(SAMPLES_DIR / "compromised_tenant")
        playbook = RevocationPlaybookEngine().generate_playbook(report)
        self.assertEqual(playbook["gate_status"], "BLOCKED")
        self.assertGreaterEqual(len(playbook["revocation_steps"]), 5)
        commands = " ".join(step["command"] for step in playbook["revocation_steps"])
        self.assertIn("Remove-MgOauth2PermissionGrant", commands)
        self.assertIn("Set-BrowserPolicy", commands)

    def test_mcp_jsonrpc_server_protocol(self) -> None:
        server = LokiMCPServer()
        init_resp = server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "loki-oauth-defense")

        tools_resp = server.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tool_names = [t["name"] for t in tools_resp["result"]["tools"]]
        self.assertEqual(
            tool_names,
            ["loki_audit_oauth_grants", "loki_hunt_shadow_ai", "loki_generate_revocation_playbook"],
        )

        call_resp = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "loki_audit_oauth_grants",
                    "arguments": {"target_dir": str(SAMPLES_DIR / "compromised_tenant")},
                },
            }
        )
        payload = json.loads(call_resp["result"]["content"][0]["text"])
        self.assertEqual(payload["gate_status"], "BLOCKED")
        self.assertGreater(payload["counts"]["CRITICAL"], 0)

    def test_cli_exit_codes(self) -> None:
        self.assertEqual(main(["scan", str(SAMPLES_DIR / "compromised_tenant")]), 1)
        self.assertEqual(main(["scan", str(SAMPLES_DIR / "hardened_tenant")]), 0)
        self.assertEqual(main(["playbook", str(SAMPLES_DIR / "compromised_tenant")]), 0)


if __name__ == "__main__":
    unittest.main()

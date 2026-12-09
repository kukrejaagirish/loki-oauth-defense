import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

from loki_oauth import __version__
from loki_oauth.engines.consent_auditor import ConsentPhishingAuditor
from loki_oauth.engines.revocation_playbook import RevocationPlaybookEngine
from loki_oauth.engines.shadow_ai_hunter import ShadowAIHunter


class LokiMCPServer:
    """JSON-RPC 2.0 MCP Server exposing L.O.K.I. OAuth & Shadow AI Defense tools."""

    PROTOCOL_VERSION = "2024-11-05"

    def __init__(self) -> None:
        self.consent_auditor = ConsentPhishingAuditor()
        self.shadow_hunter = ShadowAIHunter()
        self.playbook_engine = RevocationPlaybookEngine()

    def list_tools(self) -> List[Dict[str, Any]]:
        return [
            {
                "name": "loki_audit_oauth_grants",
                "description": "Audit Entra ID, Google Workspace, and GitHub OAuth2 consent grants for consent phishing and illicit scopes.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target_dir": {"type": "string", "description": "Path to tenant export directory containing oauth_grants.json"}
                    },
                    "required": ["target_dir"],
                },
            },
            {
                "name": "loki_hunt_shadow_ai",
                "description": "Hunt unsanctioned AI browser extensions, meeting notetakers, and dormant OAuth tokens.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target_dir": {"type": "string", "description": "Path to tenant export directory containing shadow_ai_inventory.json"}
                    },
                    "required": ["target_dir"],
                },
            },
            {
                "name": "loki_generate_revocation_playbook",
                "description": "Generate an automated PowerShell / GAM / GitHub CLI revocation playbook and tenant security gate.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target_dir": {"type": "string", "description": "Path to tenant export directory"}
                    },
                    "required": ["target_dir"],
                },
            },
        ]

    def _load_json(self, path: Path) -> List[Dict[str, Any]]:
        if not path.exists():
            return []
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []

    def call_tool(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        target_dir = Path(arguments.get("target_dir", "."))
        start = time.perf_counter()

        if name == "loki_audit_oauth_grants":
            grants = self._load_json(target_dir / "oauth_grants.json")
            findings = self.consent_auditor.audit(grants)
            report = self.playbook_engine.build_report(
                str(target_dir), len(grants), findings, (time.perf_counter() - start) * 1000
            )
            return report.to_dict()

        if name == "loki_hunt_shadow_ai":
            inventory = self._load_json(target_dir / "shadow_ai_inventory.json")
            findings = self.shadow_hunter.hunt(inventory)
            report = self.playbook_engine.build_report(
                str(target_dir), len(inventory), findings, (time.perf_counter() - start) * 1000
            )
            return report.to_dict()

        if name == "loki_generate_revocation_playbook":
            grants = self._load_json(target_dir / "oauth_grants.json")
            inventory = self._load_json(target_dir / "shadow_ai_inventory.json")
            findings = self.consent_auditor.audit(grants) + self.shadow_hunter.hunt(inventory)
            report = self.playbook_engine.build_report(
                str(target_dir), len(grants) + len(inventory), findings, (time.perf_counter() - start) * 1000
            )
            return self.playbook_engine.generate_playbook(report)

        raise ValueError(f"Unknown tool: {name}")

    def handle_request(self, req: Dict[str, Any]) -> Dict[str, Any]:
        req_id = req.get("id")
        method = req.get("method", "")
        params = req.get("params") or {}

        try:
            if method == "initialize":
                result = {
                    "protocolVersion": self.PROTOCOL_VERSION,
                    "serverInfo": {"name": "loki-oauth-defense", "version": __version__},
                    "capabilities": {"tools": {}},
                }
            elif method == "tools/list":
                result = {"tools": self.list_tools()}
            elif method == "tools/call":
                tool_name = params.get("name", "")
                arguments = params.get("arguments") or {}
                payload = self.call_tool(tool_name, arguments)
                result = {"content": [{"type": "text", "text": json.dumps(payload, indent=2)}]}
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Method not found: {method}"},
                }
            return {"jsonrpc": "2.0", "id": req_id, "result": result}
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32000, "message": str(exc)},
            }

    def serve_stdio(self) -> None:
        for line in sys.stdin:
            raw = line.strip()
            if not raw:
                continue
            req = json.loads(raw)
            resp = self.handle_request(req)
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()

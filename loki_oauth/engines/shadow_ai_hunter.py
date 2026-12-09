from typing import Any, Dict, List
from loki_oauth.models import OAuthFinding, Severity


DANGEROUS_EXTENSION_PERMS = {
    "<all_urls>",
    "clipboardRead",
    "cookies",
    "webRequest",
    "webRequestBlocking",
    "debugger",
}

UNSANCTIONED_AI_KEYWORDS = (
    "notetaker",
    "otter",
    "fireflies",
    "read.ai",
    "fathom",
    "copilot-helper",
    "gpt-sidebar",
    "ai-writer",
    "summarize-all",
)


class ShadowAIHunter:
    """Hunts unsanctioned AI browser extensions, rogue AI meeting bots, and dormant OAuth tokens."""

    def hunt(self, inventory: List[Dict[str, Any]]) -> List[OAuthFinding]:
        findings: List[OAuthFinding] = []
        for item in inventory:
            name = item.get("name", "UnknownExtension")
            item_type = item.get("type", "browser_extension")
            provider = item.get("provider", "chrome_enterprise")
            item_id = item.get("id", "unknown-ext-id")
            approved = bool(item.get("approved", False))
            permissions = set(item.get("permissions", []))
            last_used_days = int(item.get("last_used_days", 0))
            users_count = int(item.get("users_count", 1))

            revocation_cmd = self._build_block_cmd(item_type, provider, item_id, name)

            bad_perms = sorted(permissions.intersection(DANGEROUS_EXTENSION_PERMS))
            if not approved and bad_perms:
                findings.append(
                    OAuthFinding(
                        rule_id="LOKI-SHAD-001",
                        severity=Severity.HIGH if "<all_urls>" not in bad_perms else Severity.CRITICAL,
                        title="Unsanctioned Extension with Invasive DOM/Clipboard/Cookie Access",
                        app_name=name,
                        provider=provider,
                        evidence=f"Unapproved {item_type} '{name}' ({users_count} user(s)) holds permissions: {', '.join(bad_perms)}",
                        remediation="Add extension ID to browser ExtensionInstallBlocklist policy and purge local extension storage.",
                        mitre_ref="T1176 (Browser Extensions)",
                        revocation_cmd=revocation_cmd,
                    )
                )

            if last_used_days > 90:
                findings.append(
                    OAuthFinding(
                        rule_id="LOKI-SHAD-002",
                        severity=Severity.MEDIUM if last_used_days <= 180 else Severity.HIGH,
                        title="Dormant Rogue OAuth / Shadow AI Token (>90 Days Unused)",
                        app_name=name,
                        provider=provider,
                        evidence=f"Token/app '{name}' has been dormant for {last_used_days} days across {users_count} user(s).",
                        remediation="Revoke stale OAuth token and enforce 90-day automated token expiration.",
                        mitre_ref="T1550.001 (Use Alternate Authentication Material)",
                        revocation_cmd=revocation_cmd,
                    )
                )

            lower_name = name.lower()
            is_ai_plugin = item_type in ("ai_notetaker", "ai_plugin", "mcp_connector") or any(
                kw in lower_name for kw in UNSANCTIONED_AI_KEYWORDS
            )
            if not approved and is_ai_plugin:
                findings.append(
                    OAuthFinding(
                        rule_id="LOKI-SHAD-003",
                        severity=Severity.HIGH,
                        title="Unsanctioned Shadow AI Notetaker or External LLM Plugin",
                        app_name=name,
                        provider=provider,
                        evidence=f"Unapproved Shadow AI integration '{name}' ({item_type}) active for {users_count} user(s).",
                        remediation="Block third-party AI calendar/meeting bot joins and revoke connected OAuth workspace tokens.",
                        mitre_ref="T1567 (Exfiltration Over Web Service)",
                        revocation_cmd=revocation_cmd,
                    )
                )

        return findings

    @staticmethod
    def _build_block_cmd(item_type: str, provider: str, item_id: str, name: str) -> str:
        if item_type == "browser_extension":
            return f"Set-BrowserPolicy -ExtensionInstallBlocklist '{item_id}' # {name}"
        if "google" in provider.lower():
            return f"gam update cros_policy block_app '{item_id}'"
        return f"Revoke-MgUserSignInSession -AppId '{item_id}' # {name}"

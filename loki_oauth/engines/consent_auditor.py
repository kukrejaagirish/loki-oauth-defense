from typing import Any, Dict, List
from loki_oauth.models import OAuthFinding, Severity


HIGH_RISK_SCOPES = {
    "Mail.ReadWrite",
    "Mail.Send",
    "Files.Read.All",
    "Files.ReadWrite.All",
    "https://mail.google.com/",
    "https://www.googleapis.com/auth/drive",
    "repo",
    "admin:org",
    "write:org",
    "Directory.ReadWrite.All",
}

DIRECTORY_ROLE_SCOPES = {
    "RoleManagement.ReadWrite.Directory",
    "Application.ReadWrite.All",
    "AppRoleAssignment.ReadWrite.All",
    "Directory.ReadWrite.All",
    "https://www.googleapis.com/auth/admin.directory.user",
}

SUSPICIOUS_REDIRECT_PATTERNS = (
    "ngrok",
    "trycloudflare.com",
    "localtunnel",
    "webhook.site",
    "pipedream",
    "http://",
)


class ConsentPhishingAuditor:
    """Detects illicit OAuth consent grants, unverified multi-tenant apps, and hijacked redirect URIs."""

    def audit(self, grants: List[Dict[str, Any]]) -> List[OAuthFinding]:
        findings: List[OAuthFinding] = []
        for grant in grants:
            app_name = grant.get("app_name", "UnknownApp")
            provider = grant.get("provider", "entra_id")
            app_id = grant.get("app_id", "unknown-id")
            scopes = set(grant.get("scopes", []))
            verified = bool(grant.get("publisher_verified", False))
            multi_tenant = bool(grant.get("multi_tenant", False))
            redirect_uris = grant.get("redirect_uris", [])
            grant_id = grant.get("grant_id", app_id)

            revocation_cmd = self._build_revocation_cmd(provider, grant_id, app_id, grant.get("principal", ""))

            matched_high_risk = sorted(scopes.intersection(HIGH_RISK_SCOPES))
            if matched_high_risk:
                findings.append(
                    OAuthFinding(
                        rule_id="LOKI-OAUTH-001",
                        severity=Severity.CRITICAL if not verified else Severity.HIGH,
                        title="High-Risk OAuth Data Exfiltration Scopes Granted",
                        app_name=app_name,
                        provider=provider,
                        evidence=f"App '{app_name}' ({app_id}) holds sensitive scopes: {', '.join(matched_high_risk)}",
                        remediation="Revoke OAuth2 permission grant immediately and enforce admin consent workflow for sensitive scopes.",
                        mitre_ref="T1528 (Steal Application Access Token)",
                        revocation_cmd=revocation_cmd,
                    )
                )

            if not verified and multi_tenant and "offline_access" in scopes:
                findings.append(
                    OAuthFinding(
                        rule_id="LOKI-OAUTH-002",
                        severity=Severity.CRITICAL,
                        title="Unverified Multi-Tenant App with Persistent Refresh Token",
                        app_name=app_name,
                        provider=provider,
                        evidence=f"Unverified multi-tenant app '{app_name}' requested 'offline_access' for silent token refresh.",
                        remediation="Block unverified multi-tenant apps in Enterprise App Consent settings and revoke refresh tokens.",
                        mitre_ref="T1550.001 (Use Alternate Authentication Material: Application Access Token)",
                        revocation_cmd=revocation_cmd,
                    )
                )

            bad_uris = [
                uri for uri in redirect_uris
                if any(pat in uri.lower() for pat in SUSPICIOUS_REDIRECT_PATTERNS)
            ]
            if bad_uris:
                findings.append(
                    OAuthFinding(
                        rule_id="LOKI-OAUTH-003",
                        severity=Severity.HIGH,
                        title="Suspicious or Unencrypted OAuth Redirect URI",
                        app_name=app_name,
                        provider=provider,
                        evidence=f"App '{app_name}' uses suspicious redirect URI(s): {', '.join(bad_uris)}",
                        remediation="Remove ephemeral tunnel or plaintext HTTP redirect URIs and disable the service principal.",
                        mitre_ref="T1528 (Steal Application Access Token)",
                        revocation_cmd=revocation_cmd,
                    )
                )

            matched_dir = sorted(scopes.intersection(DIRECTORY_ROLE_SCOPES))
            if matched_dir:
                findings.append(
                    OAuthFinding(
                        rule_id="LOKI-OAUTH-004",
                        severity=Severity.CRITICAL,
                        title="Over-Privileged Directory or Role Escalation Scope",
                        app_name=app_name,
                        provider=provider,
                        evidence=f"App '{app_name}' granted directory/role escalation scopes: {', '.join(matched_dir)}",
                        remediation="Revoke privileged directory grant immediately and audit recent app role assignments.",
                        mitre_ref="T1098.003 (Account Manipulation: Additional Cloud Roles)",
                        revocation_cmd=revocation_cmd,
                    )
                )

        return findings

    @staticmethod
    def _build_revocation_cmd(provider: str, grant_id: str, app_id: str, principal: str) -> str:
        p = provider.lower()
        if "google" in p:
            user = principal or "user@domain.com"
            return f"gam user {user} delete token clientid {app_id}"
        if "github" in p:
            return f"gh api -X DELETE /applications/{app_id}/grant -f access_token=<TOKEN>"
        return f"Remove-MgOauth2PermissionGrant -OAuth2PermissionGrantId '{grant_id}'"

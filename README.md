<p align="center"><img src="docs/images/loki-logo.jpg" width="160" alt="L.O.K.I. Logo" /></p>

# L.O.K.I. v1.0.0 — Autonomous OAuth Consent Phishing, Shadow AI & Rogue Token Hunter

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](pyproject.toml)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero%20Stdlib-brightgreen.svg)](pyproject.toml)
[![MCP JSON-RPC 2.0](https://img.shields.io/badge/MCP-JSON--RPC%202.0-purple.svg)](loki_oauth/mcp_server.py)
[![Glama MCP Directory](https://img.shields.io/badge/Glama-MCP%20Directory-00b894.svg)](https://glama.ai/mcp/servers/kukrejaagirish/loki-oauth-defense)

**L.O.K.I.** (Layered OAuth & Keyless Identity Inspector) is a zero-dependency Python cybersecurity platform and **JSON-RPC 2.0 MCP Security Server** built to hunt **illicit OAuth2 consent phishing grants**, **unsanctioned Shadow AI browser extensions & meeting notetakers**, and **dormant rogue refresh tokens** across Microsoft Entra ID, Google Workspace, and GitHub.

Instead of just alerting on suspicious apps, L.O.K.I. scores your tenant (`0–100`, `A+`–`F`), enforces a `PASS / BLOCKED` security gate, and generates copy-pasteable **PowerShell (`Remove-MgOauth2PermissionGrant`)**, **GAM**, **Browser Policy**, and **GitHub CLI** revocation playbooks.

---

## Live Operational Terminal Captures

### 1. Compromised Tenant Audit (`BLOCKED` — Score `0/100`, Grade `F`)
![L.O.K.I. Compromised Tenant Scan](docs/images/loki-compromised-scan.svg)

### 2. Automated Token & Extension Revocation Playbook
![L.O.K.I. Revocation Playbook](docs/images/loki-revocation-playbook.svg)

### 3. Hardened Tenant Verification (`PASS` — Score `100/100`, Grade `A+`)
![L.O.K.I. Hardened Tenant Scan](docs/images/loki-hardened-scan.svg)

### 4. Unit Test Suite (6/6 Passing) & MCP JSON-RPC 2.0 Server
![L.O.K.I. Unit Tests & MCP Server](docs/images/loki-mcp-tests.svg)

---

## Detection Engines & MITRE ATT&CK Coverage

| Rule ID | Engine | Detection | MITRE ATT&CK |
| :--- | :--- | :--- | :--- |
| `LOKI-OAUTH-001` | `ConsentPhishingAuditor` | High-risk data exfiltration scopes (`Mail.ReadWrite`, `Files.Read.All`, `https://mail.google.com/`, `repo`, `admin:org`) | `T1528` |
| `LOKI-OAUTH-002` | `ConsentPhishingAuditor` | Unverified multi-tenant app holding persistent `offline_access` refresh tokens | `T1550.001` |
| `LOKI-OAUTH-003` | `ConsentPhishingAuditor` | Suspicious ephemeral/unencrypted redirect URIs (`ngrok`, `trycloudflare.com`, `http://`) | `T1528` |
| `LOKI-OAUTH-004` | `ConsentPhishingAuditor` | Over-privileged directory & role escalation scopes (`RoleManagement.ReadWrite.Directory`, `Directory.ReadWrite.All`) | `T1098.003` |
| `LOKI-SHAD-001` | `ShadowAIHunter` | Unsanctioned browser/AI extensions with `<all_urls>`, `clipboardRead`, `cookies`, or `webRequest` | `T1176` |
| `LOKI-SHAD-002` | `ShadowAIHunter` | Dormant OAuth / Shadow AI tokens unused for `> 90` days | `T1550.001` |
| `LOKI-SHAD-003` | `ShadowAIHunter` | Unapproved third-party AI meeting notetakers & external LLM plugins | `T1567` |

---

## Quickstart

```bash
git clone https://github.com/kukrejaagirish/loki-oauth-defense.git
cd loki-oauth-defense

# Scan compromised sample tenant
python3 -m loki_oauth.cli scan samples/compromised_tenant

# Generate automated revocation playbook
python3 -m loki_oauth.cli playbook samples/compromised_tenant

# Verify hardened tenant
python3 -m loki_oauth.cli scan samples/hardened_tenant

# Run unit tests
python3 -m unittest discover -s tests -v
```

---

## JSON-RPC 2.0 MCP Server Integration

Start L.O.K.I. as a stdio MCP server for Claude Desktop, Cursor, or autonomous SOC agents:

```bash
python3 -m loki_oauth.cli mcp
```

Exposed MCP tools:
- `loki_audit_oauth_grants`
- `loki_hunt_shadow_ai`
- `loki_generate_revocation_playbook`

Listed on Glama MCP Directory: [L.O.K.I. MCP Security Server](https://glama.ai/mcp/servers/kukrejaagirish/loki-oauth-defense)

---

## Author

**Mr. Girish Ramesh Kukreja, Cybersecurity Researcher**
- GitHub: [@kukrejaagirish](https://github.com/kukrejaagirish)
- LinkedIn: [Girish Ramesh Kukreja](https://www.linkedin.com/in/girish-ramesh-kukreja-a12b37365)
- License: MIT

# Cloudflare Call Runbook

Use this for the Cloudflare call and as a handoff to Cloudflare users who want to run the custom MCP tools locally.

## Core story

Cloudflare already has high-fidelity HTTP, WAF, Bot Management, geo, and edge/origin telemetry. Sentinel custom MCP tools turn those known detection patterns into deterministic agent tools that Claude Code, VS Code Copilot, or a product agent can call.

## Before the call

1. Seed Cloudflare data with LogSeeder using `logseeder/CloudflareV2_CL.json`.
2. Publish `Cloudflare-Sentinel-MCP-Tools`.
3. Run the local tool runner and confirm every tool returns rows.
4. Generate `.mcp.json` for Claude Code.

## Suggested call flow

1. **Posture:** `Cloudflare_Zone_Security_Posture`
2. **Reputation:** `Cloudflare_Bad_Client_IP_Reputation`
3. **Automation:** `Cloudflare_Bot_UserAgent_Anomalies`
4. **WAF gap:** `Cloudflare_WAF_Allowed_Threats`
5. **Exploit path:** `Cloudflare_Suspicious_Request_Patterns` and `Cloudflare_XSS_Probing_Patterns`
6. **Entity pivot:** `Cloudflare_Client_IP_Investigation`

## Claude Code prompt

```text
Read this repo. Use the Cloudflare-Sentinel-MCP-Tools MCP server from .mcp.json.
Call Cloudflare_Zone_Security_Posture, then Cloudflare_Bad_Client_IP_Reputation, then Cloudflare_WAF_Allowed_Threats.
Summarize the top Cloudflare security findings and tell me which IP or zone I should investigate next.
```

## Validation queries

```kql
CloudflareV2_CL
| where TimeGenerated > ago(24h)
| summarize Rows=count(), LastSeen=max(TimeGenerated)
```

```kql
CloudflareV2_CL
| summarize by ClientIPClass, ClientCountry, ClientRequestMethod, SecurityAction
```

## Common failure modes

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| Tools publish but return no rows | No rows in `CloudflareV2_CL` for the last 24h | Re-run LogSeeder or confirm production CCF ingestion |
| Tool errors on legacy field names | Tool copied analytic-rule KQL verbatim | Use this repo's `CloudflareV2_CL` tools, not raw `Cloudflare` parser rules |
| WAF tool shows clean traffic as threat | WAF score interpreted backwards | Remember low WAF attack score is suspicious; high is clean |
| Claude Code 401/403 | Token expired or identity lacks access | Regenerate `.mcp.json` with a fresh token and verify roles |

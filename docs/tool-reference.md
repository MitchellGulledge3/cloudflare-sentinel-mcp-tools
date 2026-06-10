# Cloudflare Custom MCP Tool Reference

These tools are designed for agents that need precise, callable Sentinel capabilities over Cloudflare CCF data in `CloudflareV2_CL`.

## Shared design choices

- **Primary table:** `CloudflareV2_CL`.
- **Rule lineage:** tools are inspired by official Cloudflare CCF analytic rules, but re-authored against real CCF columns.
- **WAF score semantics:** Cloudflare WAF attack scores are low-is-bad. The tools treat scores `<= 20` as likely malicious.
- **HTTP status:** tools use `EdgeResponseStatus` and `OriginResponseStatus`, not legacy `HttpStatusCode`.
- **Parameter syntax:** Kqs tools use single-brace placeholders such as `{ClientIP}`.

## `Cloudflare_Zone_Security_Posture`

Executive posture by zone: total requests, unique client IPs, blocked/challenged requests, allowed threats, bad reputation traffic, bot-like traffic, HTTP errors, suspicious geo requests, bytes, methods, countries, and top hosts.

## `Cloudflare_Bad_Client_IP_Reputation`

Inspired by `CloudflareCCFBadClientIp`. Finds client IPs with `ClientIPClass` values such as `badHost`, `greylist`, `securityScanner`, `scan`, `tor`, and `unknown`.

## `Cloudflare_Bot_UserAgent_Anomalies`

Inspired by `CloudflareCCFEmptyUA` and `CloudflareCCFMultipleUAs`. Finds empty user agents, many user agents per IP/time window, and low BotScore automation.

## `Cloudflare_Origin_Error_Burst_Detection`

Inspired by `CloudflareCCFMultipleErrorsSource`. Finds client IPs causing bursts of edge/origin HTTP errors over five-minute windows. Threshold is tuned to sample data (`>5`) instead of the original rule's production threshold (`>100`).

## `Cloudflare_Unexpected_Geo_Access`

Inspired by `CloudflareCCFUnexpectedCountry`. Summarizes requests from watchlist countries such as CN, HK, RU, and IR.

## `Cloudflare_Suspicious_Request_Patterns`

Inspired by `CloudflareCCFUnexpectedPost`, `CloudflareCCFUnexpectedRequest`, and `CloudflareCCFUnexpectedUrl`. Finds admin/sensitive path probes, private-IP URL/SSRF patterns, and successful POST/PUT to file-like paths.

## `Cloudflare_WAF_Allowed_Threats`

Inspired by `CloudflareCCFWafThreatAllowed`. Finds requests where `SecurityAction == "allow"` despite security rule evidence or low WAF attack scores.

## `Cloudflare_XSS_Probing_Patterns`

Inspired by `CloudflareCCFXSSProbingPattern`. Finds XSS payload patterns, `%00` null-byte probing, and low WAF XSS attack scores.

## `Cloudflare_Client_IP_Investigation`

Required arguments:

```json
{
  "workspaceId": "<workspace-customer-id>",
  "ClientIP": "203.0.113.42"
}
```

Summarizes one client IP across zones, countries, reputation classes, methods, hosts, URIs, user agents, statuses, security actions, BotScore, WAF scores, and Ray IDs.

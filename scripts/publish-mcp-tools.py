from __future__ import annotations

"""Publish Cloudflare production-table KQL files as Microsoft Sentinel custom MCP tools."""

import argparse
import json
import pathlib
import re
import subprocess
import sys
import urllib.error
import urllib.request

SENTINEL_RESOURCE_ID = "4500ebfb-89b6-4b14-a480-7f749797bfcd"
API_BASE = "https://api.securityplatform.microsoft.com/aiprimitives/mcpToolCollections"

DESCRIPTIONS = {
    "Cloudflare_Zone_Security_Posture": "Summarize Cloudflare zone security posture from CloudflareV2_CL: requests, blocked/challenged traffic, allowed threats, bad IP reputation, bot-like traffic, HTTP errors, geo signals, and bytes.",
    "Cloudflare_Bad_Client_IP_Reputation": "Find Cloudflare requests from risky client IP reputation classes such as badHost, greylist, securityScanner, scan, unknown, and tor.",
    "Cloudflare_Bot_UserAgent_Anomalies": "Hunt Cloudflare automation signals: empty user agents, many user agents per IP/time window, and low BotScore traffic.",
    "Cloudflare_Origin_Error_Burst_Detection": "Detect Cloudflare client IPs causing bursts of edge/origin HTTP errors over five-minute windows.",
    "Cloudflare_Unexpected_Geo_Access": "Summarize Cloudflare access from watchlist countries such as CN, HK, RU, and IR.",
    "Cloudflare_Suspicious_Request_Patterns": "Detect suspicious Cloudflare requests including admin/sensitive paths, private-IP URL/SSRF patterns, and successful POST/PUT to file-like paths.",
    "Cloudflare_WAF_Allowed_Threats": "Find Cloudflare WAF/security events that were allowed despite rule evidence or low WAF attack scores.",
    "Cloudflare_XSS_Probing_Patterns": "Detect XSS probing patterns in Cloudflare requests using payload regexes, null-byte counts, and low WAF XSS attack scores.",
    "Cloudflare_Client_IP_Investigation": "Investigate one Cloudflare client IP across zones, methods, hosts, URIs, user agents, statuses, security actions, BotScore, WAF scores, and Ray IDs.",
}

ARGUMENT_DESCRIPTIONS = {
    "ClientIP": "Cloudflare client IP address to investigate, such as 203.0.113.42.",
}

PLACEHOLDER_PATTERN = re.compile(r"(?<!{){\s*([A-Za-z_][A-Za-z0-9_]*)\s*}(?!})")


def az_token() -> str:
    completed = subprocess.run(
        ["az", "account", "get-access-token", "--resource", SENTINEL_RESOURCE_ID, "--query", "accessToken", "-o", "tsv"],
        check=True,
        capture_output=True,
        text=True,
    )
    return completed.stdout.strip()


def request(method: str, url: str, token: str, payload: dict, *, allow_conflict: bool = False) -> dict:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method=method,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        details = exc.read().decode("utf-8", errors="replace")
        if allow_conflict and exc.code == 409:
            return {"status": "exists", "details": details}
        raise RuntimeError(f"{method} {url} failed: HTTP {exc.code}: {details}") from exc


def tool_payload(collection: str, workspace_id: str, query_path: pathlib.Path) -> dict:
    name = query_path.stem
    query_format = query_path.read_text().strip()
    placeholders = sorted({match.group(1) for match in PLACEHOLDER_PATTERN.finditer(query_format)})
    argument_properties = {
        "workspaceId": {"type": "string", "description": "Log Analytics workspace/customer ID to query."}
    }
    required_arguments = ["workspaceId"]
    for placeholder in placeholders:
        if placeholder == "workspaceId":
            continue
        argument_properties[placeholder] = {
            "type": "string",
            "description": ARGUMENT_DESCRIPTIONS.get(placeholder, f"Value to substitute for {placeholder}."),
        }
        required_arguments.append(placeholder)

    return {
        "name": name,
        "title": name.replace("_", " "),
        "description": DESCRIPTIONS.get(name, f"Run the {name.replace('_', ' ')} KQL investigation."),
        "collectionName": collection,
        "properties": {
            "mcpToolType": "Kqs",
            "queryFormat": query_format,
            "arguments": {
                "type": "object",
                "properties": argument_properties,
                "required": required_arguments,
            },
            "defaultArgumentValues": {"workspaceId": workspace_id},
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Publish production Cloudflare KQL files as Sentinel custom MCP tools.")
    parser.add_argument("--collection", default="Cloudflare-Sentinel-MCP-Tools")
    parser.add_argument("--workspace-id", required=True)
    parser.add_argument("--tools-dir", default=str(pathlib.Path(__file__).parents[1] / "mcp-tools"))
    parser.add_argument("--dry-run", action="store_true", help="Print collection/tool payloads without calling the Sentinel authoring API.")
    args = parser.parse_args()

    collection_payload = {
        "name": args.collection,
        "title": "Cloudflare Sentinel Custom MCP Tools",
        "description": "Custom Sentinel MCP tools for production Cloudflare CCF web/WAF/security telemetry: zone posture, IP reputation, bot/user-agent anomalies, error bursts, geo anomalies, suspicious paths, WAF allowed threats, XSS probing, and client-IP investigations.",
    }
    print(f"Publishing collection: {args.collection}")
    if args.dry_run:
        print(json.dumps(collection_payload, indent=2))
        token = ""
    else:
        token = az_token()
        print(json.dumps(request("PUT", f"{API_BASE}/{args.collection}", token, collection_payload, allow_conflict=True), indent=2))

    for query_path in sorted(pathlib.Path(args.tools_dir).glob("*.kql")):
        payload = tool_payload(args.collection, args.workspace_id, query_path)
        print(f"\nPublishing tool: {payload['name']}")
        if args.dry_run:
            print(json.dumps(payload, indent=2))
        else:
            print(json.dumps(request("PUT", f"{API_BASE}/{args.collection}/tools/{payload['name']}", token, payload), indent=2))

    return 0


if __name__ == "__main__":
    sys.exit(main())

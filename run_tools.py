from __future__ import annotations

"""Interactive terminal runner for the Cloudflare Sentinel custom MCP tools."""

import argparse
import asyncio
import json
import os
import re
from typing import Any

from dotenv import load_dotenv

from sentinel_mcp_tools.client import MCPToolResult, SentinelMCPClient


CLOUDFLARE_TOOLS = {
    "posture": "Cloudflare_Zone_Security_Posture",
    "bad_ip": "Cloudflare_Bad_Client_IP_Reputation",
    "bot": "Cloudflare_Bot_UserAgent_Anomalies",
    "errors": "Cloudflare_Origin_Error_Burst_Detection",
    "geo": "Cloudflare_Unexpected_Geo_Access",
    "patterns": "Cloudflare_Suspicious_Request_Patterns",
    "waf": "Cloudflare_WAF_Allowed_Threats",
    "xss": "Cloudflare_XSS_Probing_Patterns",
    "client_ip": "Cloudflare_Client_IP_Investigation",
}

TOOL_ROUTES = [
    (("bad ip", "reputation", "tor", "scanner", "greylist"), CLOUDFLARE_TOOLS["bad_ip"]),
    (("bot", "user agent", "ua", "automation", "botscore"), CLOUDFLARE_TOOLS["bot"]),
    (("error", "errors", "500", "502", "burst"), CLOUDFLARE_TOOLS["errors"]),
    (("country", "geo", "geography", "cn", "hk", "ru", "ir"), CLOUDFLARE_TOOLS["geo"]),
    (("ssrf", "admin", "unexpected request", "unexpected post", "private ip", "path", "suspicious request", "request pattern", "request patterns"), CLOUDFLARE_TOOLS["patterns"]),
    (("waf", "allowed threat", "attack score", "sqli", "rce"), CLOUDFLARE_TOOLS["waf"]),
    (("xss", "script", "alert(", "probing"), CLOUDFLARE_TOOLS["xss"]),
    (("client ip", "ip investigation", "investigate ip", "ray id"), CLOUDFLARE_TOOLS["client_ip"]),
]

EXAMPLE_PROMPTS = [
    "Summarize Cloudflare zone security posture",
    "Show bad Cloudflare client IP reputation",
    "Find Cloudflare bot and user-agent anomalies",
    "Detect Cloudflare origin error bursts",
    "Show unexpected Cloudflare country access",
    "Find suspicious Cloudflare request patterns",
    "Show Cloudflare WAF allowed threats",
    "Find Cloudflare XSS probing patterns",
    "Investigate Cloudflare client IP 203.0.113.42",
]


def parse_json_env(name: str, default: dict[str, Any]) -> dict[str, Any]:
    raw = os.getenv(name)
    if not raw:
        return default
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{name} must be valid JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"{name} must be a JSON object.")
    return value


def extract_client_ip(message: str) -> str:
    match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", message)
    if match:
        return match.group(0)
    fallback = os.getenv("CLIENT_IP")
    if fallback and not fallback.startswith("<"):
        return fallback
    raise ValueError("Client IP investigation requires an IP address in the prompt or CLIENT_IP in the environment.")


def render_arguments(message: str, tool_name: str, template: str, defaults: dict[str, Any]) -> dict[str, Any]:
    rendered = template.replace("{message}", message)
    try:
        args = json.loads(rendered)
    except json.JSONDecodeError as exc:
        raise ValueError(f"MCP_TOOL_ARGUMENT_TEMPLATE rendered invalid JSON: {exc}") from exc
    if not isinstance(args, dict):
        raise ValueError("MCP_TOOL_ARGUMENT_TEMPLATE must render to a JSON object.")
    merged = {**args, **defaults}
    if tool_name == CLOUDFLARE_TOOLS["client_ip"]:
        merged.setdefault("ClientIP", extract_client_ip(message))
    return merged


def select_tool(prompt: str) -> str:
    configured = os.getenv("SENTINEL_MCP_TOOL", "").strip()
    prompt_lower = prompt.lower()
    for keywords, tool_name in TOOL_ROUTES:
        if any(keyword in prompt_lower for keyword in keywords):
            return tool_name
    return configured or CLOUDFLARE_TOOLS["posture"]


def create_mcp_client() -> SentinelMCPClient:
    return SentinelMCPClient(
        collection=os.getenv("SENTINEL_MCP_COLLECTION"),
        server_url=os.getenv("SENTINEL_MCP_SERVER_URL"),
    )


async def run_prompt(prompt: str, *, show_raw: bool) -> None:
    tool_name = select_tool(prompt)
    template = os.getenv("MCP_TOOL_ARGUMENT_TEMPLATE", "{}")
    defaults = parse_json_env("MCP_DEFAULT_ARGUMENTS", {})
    arguments = render_arguments(prompt, tool_name, template, defaults)

    print(f"\nPrompt: {prompt}")
    print(f"Tool:   {tool_name}")
    print(f"Args:   {json.dumps(arguments, sort_keys=True)}")
    print("Status: calling Sentinel MCP...\n")

    client = create_mcp_client()
    await client.connect()
    try:
        result: MCPToolResult = await client.call_tool(tool_name, arguments)
    finally:
        await client.close()

    raw_text = result.text or json.dumps(result.content, indent=2)
    print("Result")
    print("------")
    print(raw_text)


async def interactive_loop(show_raw: bool) -> None:
    print("Cloudflare Sentinel Custom MCP Tool Runner")
    print("Type a prompt and press Enter. Type 'examples' to list prompts or 'quit' to exit.\n")
    print("Examples:")
    for prompt in EXAMPLE_PROMPTS:
        print(f"  - {prompt}")

    while True:
        try:
            prompt = input("\ncloudflare-mcp> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return

        if not prompt:
            continue
        if prompt.lower() in {"quit", "exit", "q"}:
            return
        if prompt.lower() == "examples":
            for example in EXAMPLE_PROMPTS:
                print(f"  - {example}")
            continue

        try:
            await run_prompt(prompt, show_raw=show_raw)
        except Exception as exc:
            print(f"Error: {exc}")


def main() -> None:
    load_dotenv()
    parser = argparse.ArgumentParser(description="Run the Cloudflare Sentinel custom MCP terminal client.")
    parser.add_argument("--prompt", help="Run one prompt and exit instead of starting the interactive loop.")
    parser.add_argument("--show-raw", action="store_true", help="Print the formatted raw MCP/Kusto result.")
    args = parser.parse_args()

    if args.prompt:
        asyncio.run(run_prompt(args.prompt, show_raw=args.show_raw))
    else:
        asyncio.run(interactive_loop(show_raw=args.show_raw))


if __name__ == "__main__":
    main()

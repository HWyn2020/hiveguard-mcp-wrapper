"""
Example: run as a pure security gateway (Mode B).

No HiveGuard agent required. Exposes the gateway primitives:
  fetch_url_safe   — HTTP fetch with INV-12 SSRF block + INV-08 scrub
  hash_data        — INV-19 approved-crypto-hash allowlist
  validate_input   — INV-11 input sanitization
  scrub_output     — INV-08 recursive secret scrubbing

Use case: an OpenClaw / LangChain / Mastra / Hermes agent (TS or Python,
doesn't matter) calls these via MCP for any risky operation. Gets
HiveGuard-grade security without porting HiveGuard.

Run:
    python examples/gateway_only.py

Test:
    # Block a metadata-endpoint fetch
    curl -X POST http://127.0.0.1:7301/mcp \\
         -H 'Content-Type: application/json' \\
         -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fetch_url_safe","arguments":{"url":"http://169.254.169.254/x"}}}'
    # → {"error": {"code": -31004, "message": "URL blocked: ..."}}
"""
from hiveguard_mcp_wrapper import HiveGuardMCPServer
from hiveguard_mcp_wrapper.gateway import build_gateway_tools
from hiveguard_mcp_wrapper.transport_http import serve_http


def main():
    tools = build_gateway_tools()
    server = HiveGuardMCPServer(
        agent=None,  # Mode B — no agent needed
        name="hiveguard-gateway",
        require_token=False,  # loopback only
        gateway_tools=tools,
    )
    print(f"Gateway tools: {[t['name'] for t in server.tools]}")
    serve_http(server, host="127.0.0.1", port=7301)


if __name__ == "__main__":
    main()

"""MCP stdio transport adapter.

A thin adapter between the official MCP Python SDK (package ``mcp``) and
:class:`Gateway`. It contains no policy: tool schemas come from the gateway,
and every call goes through :meth:`Gateway.call`, which validates, enforces
and audits independently of the transport and of the AI client.

STATUS: written against the SDK's low-level ``Server`` API but NOT executed —
the ``mcp`` package is not installed or approved in the development
environment (see docs/dependencies.md). Treat as unverified until the
dependency is approved and tests/test_mcp_adapter.py runs.

stdout carries the MCP protocol; nothing else may write to it. Worker output
is always captured through pipes, never inherited.
"""

from __future__ import annotations

import json

from .service import Gateway


class DependencyUnavailable(RuntimeError):
    pass


def build_server(gateway: Gateway):
    try:
        import anyio
        import mcp.types as types
        from mcp.server.lowlevel import Server
    except ImportError as exc:
        raise DependencyUnavailable(
            "the 'mcp' package is required for the MCP transport; see docs/dependencies.md"
        ) from exc

    server = Server("local-agent-gateway")

    @server.list_tools()
    async def _list_tools() -> list[types.Tool]:
        return [types.Tool(name=t["name"], description=t["description"], inputSchema=t["inputSchema"])
                for t in gateway.list_tools()]

    @server.call_tool()
    async def _call_tool(name: str, arguments: dict | None) -> list[types.TextContent]:
        # Gateway.call is synchronous and may wait (wait_s); keep the event loop free.
        envelope = await anyio.to_thread.run_sync(gateway.call, name, arguments or {})
        return [types.TextContent(type="text", text=json.dumps(envelope, ensure_ascii=False))]

    return server


def serve_stdio(gateway: Gateway) -> None:
    server = build_server(gateway)
    import anyio
    from mcp.server.stdio import stdio_server

    async def _main() -> None:
        async with stdio_server() as (read_stream, write_stream):
            await server.run(read_stream, write_stream, server.create_initialization_options())

    anyio.run(_main)

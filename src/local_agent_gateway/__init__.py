"""Local Agent Administration Gateway — v0.0.2 synthetic-data prototype.

The gateway core (policy, workspace confinement, restricted worker, session
lifecycle and audit) uses only the Python standard library. The MCP transport
adapter in :mod:`local_agent_gateway.mcp_server` needs the optional ``mcp``
package, which is not yet approved or installed.
"""

__version__ = "0.0.2"

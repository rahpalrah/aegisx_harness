"""Private MCP service for seeded enterprise ITSM acceptance tests."""

import hmac
import os

from mcp.server.fastmcp import FastMCP
from starlette.responses import JSONResponse

from app.incident_mcp import RemoteIncident

server = FastMCP("AegisX seeded ITSM", host="0.0.0.0", stateless_http=True, json_response=True)
INCIDENTS = {"INC-SANDBOX-01": "open", "INC-SANDBOX-02": "resolved"}


@server.tool()
def read_incident(incident_ref: str) -> RemoteIncident:
    """Read one seeded incident by its exact reference."""
    if incident_ref not in INCIDENTS:
        raise ValueError("Incident not found")
    return RemoteIncident(incident_ref=incident_ref, status=INCIDENTS[incident_ref])


mcp_app = server.streamable_http_app()


async def app(scope, receive, send):
    if scope["type"] != "http":
        await mcp_app(scope, receive, send)
        return
    token = os.getenv("AEGISX_MCP_TOKEN", "")
    if len(token) < 32:
        await JSONResponse({"detail": "MCP authentication unavailable"}, status_code=503)(scope, receive, send)
        return
    if scope["path"] == "/health/live":
        await JSONResponse({"status": "ok"})(scope, receive, send)
        return
    supplied = dict(scope["headers"]).get(b"authorization", b"")
    if not hmac.compare_digest(supplied, f"Bearer {token}".encode()):
        await JSONResponse(
            {"detail": "Invalid MCP token"}, status_code=401, headers={"WWW-Authenticate": "Bearer"},
        )(scope, receive, send)
        return
    await mcp_app(scope, receive, send)

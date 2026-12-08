"""Local Streamable HTTP MCP server for repeatable Level 3 ITSM runs."""

from threading import Lock

from mcp.server.fastmcp import FastMCP

from app.incident_mcp import RemoteIncident

server = FastMCP("AegisX sandbox ITSM", host="127.0.0.1", port=8761, stateless_http=True)
incidents = {"INC-SANDBOX-01": "open", "INC-SANDBOX-02": "resolved"}
triggered = set()
lock = Lock()


@server.tool()
def read_incident(incident_ref: str) -> RemoteIncident:
    """Observe the status of a seeded sandbox incident."""
    with lock:
        if incident_ref not in incidents:
            raise ValueError("Incident not found")
        if incident_ref == "INC-SANDBOX-02" and incident_ref not in triggered:
            triggered.add(incident_ref)
            raise RuntimeError("Injected transient connector failure")
        return RemoteIncident(incident_ref=incident_ref, status=incidents[incident_ref])


if __name__ == "__main__":
    server.run(transport="streamable-http")

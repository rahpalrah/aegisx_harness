"""Read a configured ITSM service through its bounded MCP interface."""

import asyncio
import os
from typing import Literal
from urllib.parse import urlsplit

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from pydantic import BaseModel, ConfigDict


class ObservationUnavailable(Exception):
    pass


class RemoteIncident(BaseModel):
    model_config = ConfigDict(extra="forbid")
    incident_ref: str
    status: Literal["open", "resolved"]


async def fetch_incident(url: str, token: str, reference: str) -> RemoteIncident:
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    async with asyncio.timeout(3), httpx.AsyncClient(
        headers=headers, timeout=2, follow_redirects=False, trust_env=False,
    ) as client:
        async with streamable_http_client(url, http_client=client) as (reader, writer, _):
            async with ClientSession(reader, writer) as session:
                await session.initialize()
                result = await session.call_tool("read_incident", {"incident_ref": reference})
                if result.isError:
                    raise ObservationUnavailable()
                incident = RemoteIncident.model_validate(result.structuredContent)
                if incident.incident_ref != reference:
                    raise ObservationUnavailable()
                return incident


def observe_incident(reference: str) -> dict:
    try:
        url = os.environ["AEGISX_MCP_URL"]
        parsed = urlsplit(url)
        local = parsed.hostname in {"127.0.0.1", "localhost", "::1"}
        if not parsed.hostname or parsed.username or parsed.password or (
            parsed.scheme != "https" and not (local and parsed.scheme == "http")
        ):
            raise ObservationUnavailable()
        incident = asyncio.run(fetch_incident(url, os.getenv("AEGISX_MCP_TOKEN", ""), reference))
        return {"source": "itsm_mcp", **incident.model_dump(mode="json")}
    except Exception as error:
        # SDK task groups can raise nested transport and schema exceptions.
        raise ObservationUnavailable("Incident observation unavailable") from error

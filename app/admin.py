"""Tenant and API-key administration, gated by the separate AEGISX_ADMIN_KEY secret."""

from datetime import datetime
from typing import Literal
from uuid import UUID, uuid4

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field

from app.runtime import authorize_admin, connect, new_api_key

router = APIRouter(
    prefix="/admin", tags=["Admin"], dependencies=[Depends(authorize_admin)],
    responses={403: {"description": "Admin credential required"}},
)


class TenantCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=100, pattern=r"\S")
    rate_limit_per_minute: int = Field(default=120, ge=1, le=1_000_000)
    oidc_tenant_id: str | None = Field(default=None, pattern=r"^[0-9a-fA-F-]{36}$")


class TenantUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rate_limit_per_minute: int | None = Field(default=None, ge=1, le=1_000_000)
    status: Literal["active", "suspended"] | None = None


class Tenant(BaseModel):
    id: UUID
    name: str
    status: Literal["active", "suspended"]
    rate_limit_per_minute: int
    oidc_tenant_id: str | None
    created_at: datetime


class KeyCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Literal["operator", "reviewer"]


class KeySummary(BaseModel):
    id: UUID
    prefix: str
    role: Literal["operator", "reviewer"]
    created_at: datetime
    last_used_at: datetime | None
    revoked_at: datetime | None


class KeyCreated(KeySummary):
    key: str = Field(description="Shown once. Only its SHA-256 digest is stored.")


TENANT_COLUMNS = "id, name, status, rate_limit_per_minute, oidc_tenant_id, created_at"


def tenant_or_404(conn, tenant_id):
    row = conn.execute(f"SELECT {TENANT_COLUMNS} FROM aegisx.tenants WHERE id = %s", (tenant_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Tenant not found")
    return row


@router.post("/tenants", status_code=201, response_model=Tenant)
def create_tenant(body: TenantCreate):
    try:
        with connect() as conn:
            return conn.execute(
                f"""INSERT INTO aegisx.tenants (id, name, rate_limit_per_minute, oidc_tenant_id)
                    VALUES (%s, %s, %s, %s) RETURNING {TENANT_COLUMNS}""",
                (uuid4(), body.name, body.rate_limit_per_minute, body.oidc_tenant_id),
            ).fetchone()
    except psycopg.errors.UniqueViolation:
        raise HTTPException(409, "Tenant name or identity tenant already exists") from None


@router.get("/tenants", response_model=list[Tenant])
def list_tenants():
    with connect() as conn:
        return conn.execute(f"SELECT {TENANT_COLUMNS} FROM aegisx.tenants ORDER BY created_at, id").fetchall()


@router.get("/tenants/{tenant_id}", response_model=Tenant)
def read_tenant(tenant_id: UUID):
    with connect() as conn:
        return tenant_or_404(conn, tenant_id)


@router.patch("/tenants/{tenant_id}", response_model=Tenant)
def update_tenant(tenant_id: UUID, body: TenantUpdate):
    with connect() as conn:
        current = tenant_or_404(conn, tenant_id)
        return conn.execute(
            f"""UPDATE aegisx.tenants SET rate_limit_per_minute = %s, status = %s
                WHERE id = %s RETURNING {TENANT_COLUMNS}""",
            (body.rate_limit_per_minute or current["rate_limit_per_minute"],
             body.status or current["status"], tenant_id),
        ).fetchone()


@router.post("/tenants/{tenant_id}/keys", status_code=201, response_model=KeyCreated)
def create_key(tenant_id: UUID, body: KeyCreate):
    with connect() as conn:
        tenant_or_404(conn, tenant_id)
    for _ in range(5):  # a prefix collision (1 in 36**8) is retried with a new key
        key, prefix, key_hash = new_api_key()
        try:
            with connect() as conn:
                row = conn.execute(
                    """INSERT INTO aegisx.api_keys (id, tenant_id, prefix, key_hash, role)
                       VALUES (%s, %s, %s, %s, %s)
                       RETURNING id, prefix, role, created_at, last_used_at, revoked_at""",
                    (uuid4(), tenant_id, prefix, key_hash, body.role),
                ).fetchone()
        except psycopg.errors.UniqueViolation:
            continue
        return {**row, "key": key}
    raise HTTPException(503, "Could not allocate a unique key prefix")


@router.get("/tenants/{tenant_id}/keys", response_model=list[KeySummary])
def list_keys(tenant_id: UUID):
    with connect() as conn:
        tenant_or_404(conn, tenant_id)
        return conn.execute(
            """SELECT id, prefix, role, created_at, last_used_at, revoked_at
               FROM aegisx.api_keys WHERE tenant_id = %s ORDER BY created_at, id""",
            (tenant_id,),
        ).fetchall()


@router.delete("/tenants/{tenant_id}/keys/{key_id}", status_code=204)
def revoke_key(tenant_id: UUID, key_id: UUID):
    with connect() as conn:
        row = conn.execute(
            """UPDATE aegisx.api_keys SET revoked_at = coalesce(revoked_at, clock_timestamp())
               WHERE id = %s AND tenant_id = %s RETURNING id""",
            (key_id, tenant_id),
        ).fetchone()
    if row is None:
        raise HTTPException(404, "Key not found")
    return Response(status_code=204)

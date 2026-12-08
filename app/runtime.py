import hashlib
import hmac
import os
import re
import secrets
from functools import lru_cache
from typing import Annotated, NamedTuple
from urllib.parse import urlsplit
from uuid import UUID

import jwt
import psycopg
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from psycopg.rows import dict_row

Credential = Annotated[HTTPAuthorizationCredentials, Depends(HTTPBearer())]
DEFAULT_TENANT = UUID("00000000-0000-0000-0000-000000000001")
KEY_PATTERN = re.compile(r"^agx_([a-z0-9]{8})_([A-Za-z0-9_-]{32,128})$")
PREFIX_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"


class Principal(NamedTuple):
    actor: str
    tenant_id: UUID


def new_api_key() -> tuple[str, str, str]:
    """Return (full key, prefix, sha256 of the full key). The full key is never stored."""
    prefix = "".join(secrets.choice(PREFIX_ALPHABET) for _ in range(8))
    key = f"agx_{prefix}_{secrets.token_urlsafe(32)}"
    return key, prefix, hash_key(key)


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def matches(credential: HTTPAuthorizationCredentials, key: str) -> bool:
    return hmac.compare_digest(credential.credentials.encode(), key.encode())


def identity_config():
    mode = os.getenv("AEGISX_AUTH_MODE", "shared")
    if mode == "shared":
        return None
    if mode != "oidc":
        raise ValueError("Invalid identity mode")
    issuer, audience, jwks_url = (
        os.environ[name] for name in ("AEGISX_OIDC_ISSUER", "AEGISX_OIDC_AUDIENCE", "AEGISX_OIDC_JWKS_URL")
    )
    for url in (issuer, jwks_url):
        parsed = urlsplit(url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("OIDC URLs must use HTTPS")
    if not audience:
        raise ValueError("OIDC audience is required")
    return issuer, audience, jwks_url


@lru_cache(maxsize=4)
def jwks_client(url):
    return jwt.PyJWKClient(url, timeout=2, lifespan=300)


def oidc_actor(credential: HTTPAuthorizationCredentials, role: str) -> tuple[str, str | None] | None:
    try:
        config = identity_config()
    except (KeyError, ValueError):
        raise HTTPException(503, "Identity configuration unavailable") from None
    if config is None:
        return None
    issuer, audience, jwks_url = config
    try:
        if len(credential.credentials) > 16384 or jwt.get_unverified_header(credential.credentials).get("alg") != "RS256":
            raise jwt.InvalidTokenError()
        signing_key = jwks_client(jwks_url).get_signing_key_from_jwt(credential.credentials)
        claims = jwt.decode(
            credential.credentials, signing_key.key, algorithms=["RS256"], issuer=issuer,
            audience=audience, options={"require": ["iss", "aud", "sub", "exp", "iat"]},
        )
    except jwt.PyJWKClientConnectionError:
        raise HTTPException(503, "Identity signing keys unavailable") from None
    except jwt.PyJWTError:
        raise HTTPException(401, "Invalid access token", headers={"WWW-Authenticate": "Bearer"}) from None
    subject, roles = claims["sub"], claims.get("roles")
    if not isinstance(subject, str) or not 1 <= len(subject) <= 255 or not isinstance(roles, list) or role not in roles:
        raise HTTPException(403, "Required application role missing")
    entra_tenant = None
    if urlsplit(issuer).hostname == "login.microsoftonline.com":
        try:
            tenant = UUID(claims["tid"])
            entra_tenant = str(tenant)
            if tenant != UUID(urlsplit(issuer).path.strip("/").split("/")[0]):
                raise ValueError("Unexpected tenant")
            subject = str(UUID(claims["oid"]))
        except (KeyError, AttributeError, TypeError, ValueError):
            raise HTTPException(403, "Microsoft Entra identity claims are incomplete") from None
    return f"oidc:{issuer}#{subject}", entra_tenant


def shared_actor(credential: HTTPAuthorizationCredentials, role: str) -> str:
    if role == "operator":
        key = os.environ.get("AEGISX_API_KEY", "")
        if len(key) < 32:
            raise HTTPException(503, "API authentication is unavailable")
        if not matches(credential, key):
            raise HTTPException(401, "Invalid API key", headers={"WWW-Authenticate": "Bearer"})
        return "shared:operator"
    key = os.environ.get("AEGISX_REVIEWER_KEY", "")
    operator = os.environ.get("AEGISX_API_KEY", "")
    if len(key) < 32 or key == operator:
        raise HTTPException(503, "Reviewer authentication is unavailable")
    if not matches(credential, key):
        raise HTTPException(403, "Reviewer credential required")
    return "shared:reviewer"


def verify_key(conn, token: str, role: str) -> tuple[str, UUID]:
    """Check a tenant API key in constant time; return (actor, tenant id)."""
    invalid = HTTPException(401, "Invalid API key", headers={"WWW-Authenticate": "Bearer"})
    parsed = KEY_PATTERN.match(token)
    if parsed is None:
        raise invalid
    prefix = parsed.group(1)
    row = conn.execute(
        "SELECT id, tenant_id, key_hash, role, revoked_at FROM aegisx.api_keys WHERE prefix = %s",
        (prefix,),
    ).fetchone()
    expected = row["key_hash"] if row else "0" * 64
    digest_matches = hmac.compare_digest(hash_key(token).encode(), expected.encode())
    if row is None or not digest_matches or row["revoked_at"] is not None:
        raise invalid
    if row["role"] != role:
        raise HTTPException(403, f"A {role} key is required")
    conn.execute(
        """UPDATE aegisx.api_keys SET last_used_at = clock_timestamp()
           WHERE id = %s AND (last_used_at IS NULL OR last_used_at < clock_timestamp() - interval '1 minute')""",
        (row["id"],),
    )
    return f"key:{prefix}", row["tenant_id"]


def admit(conn, tenant_id: UUID) -> None:
    """Enforce tenant status and the fixed-window per-minute limit (rolled back when rejected)."""
    tenant = conn.execute(
        "SELECT status, rate_limit_per_minute FROM aegisx.tenants WHERE id = %s", (tenant_id,)
    ).fetchone()
    if tenant is None or tenant["status"] != "active":
        raise HTTPException(403, "Tenant is not active")
    window = conn.execute(
        """INSERT INTO aegisx.rate_limit_windows (tenant_id, window_start, requests)
           VALUES (%s, date_trunc('minute', clock_timestamp()), 1)
           ON CONFLICT (tenant_id, window_start)
           DO UPDATE SET requests = aegisx.rate_limit_windows.requests + 1
           RETURNING requests,
             greatest(1, ceil(extract(epoch FROM (window_start + interval '1 minute' - clock_timestamp()))))::int
             AS retry_after""",
        (tenant_id,),
    ).fetchone()
    if window["requests"] > tenant["rate_limit_per_minute"]:
        raise HTTPException(
            429, "Tenant rate limit exceeded", headers={"Retry-After": str(window["retry_after"])},
        )


def authenticate(credential: HTTPAuthorizationCredentials, role: str) -> Principal:
    token = credential.credentials
    entra_tenant = None
    actor = None
    if not token.startswith("agx_"):
        external = oidc_actor(credential, "AegisX.Operator" if role == "operator" else "AegisX.Reviewer")
        actor, entra_tenant = external if external is not None else (shared_actor(credential, role), None)
    elif len(token) > 256:
        raise HTTPException(401, "Invalid API key", headers={"WWW-Authenticate": "Bearer"})
    try:
        with connect() as conn:
            if actor is None:
                actor, tenant_id = verify_key(conn, token, role)
            else:
                mapped = None
                if entra_tenant is not None:
                    mapped = conn.execute(
                        "SELECT id FROM aegisx.tenants WHERE oidc_tenant_id = %s", (entra_tenant,)
                    ).fetchone()
                tenant_id = mapped["id"] if mapped else DEFAULT_TENANT
            admit(conn, tenant_id)
    except psycopg.Error:
        raise HTTPException(503, "Tenant service unavailable") from None
    return Principal(actor, tenant_id)


def authorize(credential: Credential) -> Principal:
    return authenticate(credential, "operator")


def authorize_reviewer(credential: Credential) -> Principal:
    return authenticate(credential, "reviewer")


def authorize_admin(credential: Credential) -> None:
    key = os.environ.get("AEGISX_ADMIN_KEY", "")
    others = {os.environ.get("AEGISX_API_KEY", ""), os.environ.get("AEGISX_REVIEWER_KEY", "")}
    if len(key) < 32 or key in others:
        raise HTTPException(503, "Admin API is unavailable")
    if not matches(credential, key):
        raise HTTPException(403, "Admin credential required")


def connect():
    return psycopg.connect(
        os.environ["DATABASE_URL"], connect_timeout=5, row_factory=dict_row,
        options="-c statement_timeout=5000 -c lock_timeout=4000",
    )

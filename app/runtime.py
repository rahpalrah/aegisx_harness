import hmac
import os
from functools import lru_cache
from typing import Annotated
from urllib.parse import urlsplit
from uuid import UUID

import jwt
import psycopg
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from psycopg.rows import dict_row

Credential = Annotated[HTTPAuthorizationCredentials, Depends(HTTPBearer())]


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


def oidc_actor(credential: HTTPAuthorizationCredentials, role: str) -> str | None:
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
    if urlsplit(issuer).hostname == "login.microsoftonline.com":
        try:
            tenant = UUID(claims["tid"])
            if tenant != UUID(urlsplit(issuer).path.strip("/").split("/")[0]):
                raise ValueError("Unexpected tenant")
            subject = str(UUID(claims["oid"]))
        except (KeyError, AttributeError, TypeError, ValueError):
            raise HTTPException(403, "Microsoft Entra identity claims are incomplete") from None
    return f"oidc:{issuer}#{subject}"


def authorize(credential: Credential) -> str:
    actor = oidc_actor(credential, "AegisX.Operator")
    if actor is not None:
        return actor
    key = os.environ.get("AEGISX_API_KEY", "")
    if len(key) < 32:
        raise HTTPException(503, "API authentication is unavailable")
    if not matches(credential, key):
        raise HTTPException(401, "Invalid API key", headers={"WWW-Authenticate": "Bearer"})
    return "shared:operator"


def authorize_reviewer(credential: Credential) -> str:
    actor = oidc_actor(credential, "AegisX.Reviewer")
    if actor is not None:
        return actor
    key = os.environ.get("AEGISX_REVIEWER_KEY", "")
    operator = os.environ.get("AEGISX_API_KEY", "")
    if len(key) < 32 or key == operator:
        raise HTTPException(503, "Reviewer authentication is unavailable")
    if not matches(credential, key):
        raise HTTPException(403, "Reviewer credential required")
    return "shared:reviewer"


def connect():
    return psycopg.connect(
        os.environ["DATABASE_URL"], connect_timeout=5, row_factory=dict_row,
        options="-c statement_timeout=5000 -c lock_timeout=4000",
    )

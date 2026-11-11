"""Authentication and Role-Based Access Control (RBAC) Module for SecureCloud AI.

Supports:
- API Key via 'X-API-Key' header
- Bearer Token via 'Authorization: Bearer <token>' header
- Role-based authorization: 'viewer', 'analyst', 'admin'
- Audit identity tracking for analyst actions
"""

from __future__ import annotations

import logging
import os
from typing import Callable, Dict, List, Optional
from fastapi import Depends, Header, HTTPException, status
from pydantic import BaseModel

logger = logging.getLogger("securecloud.auth")


class User(BaseModel):
    """Authenticated API user and permissions context."""

    username: str
    role: str
    is_active: bool = True


# Preconfigured keys for development, automated testing, and CI/CD.
# In production, configure SECURECLOUD_API_KEYS="key:role:username,key2:role2:username2"
DEFAULT_API_KEYS: Dict[str, User] = {
    "sec-admin-key-2026": User(username="admin@securecloud.internal", role="admin"),
    "sec-analyst-key-2026": User(username="analyst@securecloud.internal", role="analyst"),
    "sec-viewer-key-2026": User(username="viewer@securecloud.internal", role="viewer"),
}


def _load_configured_keys() -> Dict[str, User]:
    """Parse configured API keys from environment variable or default registry."""
    env_keys = os.getenv("SECURECLOUD_API_KEYS", "").strip()
    if not env_keys:
        return dict(DEFAULT_API_KEYS)

    keys: Dict[str, User] = {}
    for entry in env_keys.split(","):
        parts = entry.strip().split(":")
        if len(parts) >= 2:
            key = parts[0].strip()
            role = parts[1].strip().lower()
            user = parts[2].strip() if len(parts) >= 3 else f"{role}@securecloud.internal"
            keys[key] = User(username=user, role=role)
    return keys if keys else dict(DEFAULT_API_KEYS)


def _extract_token(
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    authorization: Optional[str] = Header(None, alias="Authorization"),
) -> Optional[str]:
    """Extract API key or Bearer token from request headers."""
    if x_api_key and x_api_key.strip():
        return x_api_key.strip()
    if authorization and authorization.strip():
        val = authorization.strip()
        if val.lower().startswith("bearer "):
            return val[7:].strip()
        return val
    return None


def get_current_user(token: Optional[str] = Depends(_extract_token)) -> User:
    """Enforce authentication on protected API endpoints.

    Requires valid API key or Bearer token. Returns authenticated User context.
    """
    if not token:
        logger.warning("Unauthenticated request: missing API key or Authorization header")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Provide 'X-API-Key' or 'Authorization: Bearer <key>' header.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    valid_keys = _load_configured_keys()
    user = valid_keys.get(token)
    if not user:
        logger.warning("Authentication failed: invalid token provided (%s...)", token[:6] if len(token) > 6 else "***")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired API key.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    logger.debug("Authenticated request by '%s' with role '%s'", user.username, user.role)
    return user


def get_optional_user(token: Optional[str] = Depends(_extract_token)) -> Optional[User]:
    """Optional authentication for public or backwards-compatible endpoints."""
    if not token:
        return None
    valid_keys = _load_configured_keys()
    return valid_keys.get(token)


def require_role(allowed_roles: List[str]) -> Callable[[User], User]:
    """Factory creating an authorization dependency requiring specific user roles."""

    def role_checker(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in allowed_roles:
            logger.warning(
                "Access forbidden: user '%s' with role '%s' denied access. Required roles: %s",
                current_user.username,
                current_user.role,
                allowed_roles,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden: role '{current_user.role}' lacks permission for this action. Required: {allowed_roles}",
            )
        return current_user

    return role_checker

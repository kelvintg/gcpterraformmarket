"""Authentication and authorization.

Every API call carries a Firebase Authentication ID token (Authorization: Bearer). The token must:
  - be valid and not revoked (checked against Identity Platform)
  - carry custom claims soc_tenant == this tenant and soc_role in viewer / analyst / admin
    (claims are only ever set by portal admins through /api/v1/admin/users)
  - have been obtained with a second factor (TOTP) when REQUIRE_MFA is on
"""
from __future__ import annotations

import threading
from dataclasses import dataclass
from functools import lru_cache

from fastapi import Depends, HTTPException, Request

from .config import settings

ROLES = {"viewer": 0, "analyst": 1, "admin": 2}


@dataclass(frozen=True)
class User:
    uid: str
    email: str
    role: str
    mfa: bool
    name: str = ""

    def can(self, role: str) -> bool:
        return ROLES[self.role] >= ROLES[role]


_init_lock = threading.Lock()


@lru_cache(maxsize=1)
def firebase_app():
    import firebase_admin

    with _init_lock:
        try:
            return firebase_admin.get_app()
        except ValueError:
            return firebase_admin.initialize_app(options={"projectId": settings.project})


def verify_token(request: Request) -> dict:
    """Returns the decoded ID token. Overridden in tests."""
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("bearer ") or len(header) > 8192:
        raise HTTPException(401, {"code": "unauthenticated", "message": "Sign in required"})
    token = header[7:].strip()

    from firebase_admin import auth

    try:
        return auth.verify_id_token(token, app=firebase_app(), check_revoked=True, clock_skew_seconds=10)
    except auth.RevokedIdTokenError:
        raise HTTPException(401, {"code": "revoked", "message": "Session revoked, sign in again"}) from None
    except auth.UserDisabledError:
        raise HTTPException(403, {"code": "disabled", "message": "Account disabled"}) from None
    except (auth.ExpiredIdTokenError, auth.InvalidIdTokenError, ValueError):
        raise HTTPException(401, {"code": "invalid_token", "message": "Invalid or expired session"}) from None


def _user_from_claims(claims: dict, allow_no_mfa: bool) -> User:
    role = claims.get("soc_role")
    if claims.get("soc_tenant") != settings.tenant or role not in ROLES:
        raise HTTPException(403, {"code": "not_provisioned", "message": "Your account has no access to this SOC tenant"})
    mfa = bool((claims.get("firebase") or {}).get("sign_in_second_factor"))
    if settings.require_mfa and not mfa and not allow_no_mfa:
        raise HTTPException(403, {"code": "mfa_required", "message": "Two-step verification is required"})
    request_state_user = User(uid=claims["uid"] if "uid" in claims else claims["sub"], email=claims.get("email", ""), role=role, mfa=mfa, name=claims.get("name", ""))
    return request_state_user


def require(role: str = "viewer", allow_no_mfa: bool = False):
    def dependency(request: Request, claims: dict = Depends(verify_token)) -> User:
        user = _user_from_claims(claims, allow_no_mfa)
        if not user.can(role):
            raise HTTPException(403, {"code": "forbidden", "message": f"Requires the {role} role"})
        request.state.user = user
        return user

    return dependency


viewer = require("viewer")
analyst = require("analyst")
admin = require("admin")
any_signed_in = require("viewer", allow_no_mfa=True)

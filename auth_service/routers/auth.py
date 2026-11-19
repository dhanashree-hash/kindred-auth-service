"""Auth service HTTP endpoints.

Routes:
  POST /auth/register   — create account, return token pair
  POST /auth/login      — verify credentials, return token pair
  POST /auth/refresh    — exchange refresh token for new access token
  POST /auth/verify     — validate an access token, return user claims
  POST /auth/revoke     — bump session_version to invalidate all tokens
  GET  /auth/profile/{user_id}  — fetch profile data for a user
  PUT  /auth/profile/{user_id}  — update profile data for a user
"""

from __future__ import annotations

import logging
import re

import jwt
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session as DbSession

from ..deps import get_db
from ..logging_config import mask_email
from ..models import User
from ..schemas import (
    DemoLoginRequest,
    LoginRequest,
    ProfileResponse,
    RefreshRequest,
    RegisterRequest,
    RevokeRequest,
    TokenResponse,
    UpdateProfileRequest,
    UserClaims,
    UserListItem,
    VerifyRequest,
)
from ..security import (
    DUMMY_HASH,
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    verify_password,
)
from .. import config

router = APIRouter(prefix="/auth")
logger = logging.getLogger("auth_service.auth")

_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _commit(db: DbSession, action: str) -> None:
    """Commit, logging and rolling back on database failure."""
    try:
        db.commit()
    except SQLAlchemyError:
        db.rollback()
        logger.exception("Database commit failed during %s", action)
        raise


def _token_pair(user: User) -> TokenResponse:
    return TokenResponse(
        access_token=create_access_token(user.id, user.session_version),
        refresh_token=create_refresh_token(user.id, user.session_version),
    )


def _user_claims(user: User) -> UserClaims:
    return UserClaims(
        user_id=user.id,
        email=user.email,
        display_name=user.display_name,
        photo_url=user.photo_url,
        location=user.location,
        bio=user.bio,
        interests=user.interests or [],
        session_version=user.session_version,
    )


@router.post("/register", response_model=TokenResponse, status_code=201)
def register(body: RegisterRequest, db: DbSession = Depends(get_db)):
    email = body.email.strip().lower()
    display_name = " ".join(body.display_name.split())

    if db.scalar(select(User.id).where(User.email == email)):
        logger.warning("Register rejected: email already registered email=%s", mask_email(email))
        raise HTTPException(status_code=409, detail="Email already registered.")

    # Filter interests to only mediums that actually exist in the backend.
    # We store whatever the client sends; the backend enforces the valid set.
    user = User(
        email=email,
        password_hash=hash_password(body.password),
        display_name=display_name,
        location=body.location.strip(),
        interests=body.interests,
    )
    db.add(user)
    _commit(db, "register")
    logger.info("Register succeeded user_id=%s email=%s", user.id, mask_email(email))
    return _token_pair(user)


@router.post("/login", response_model=TokenResponse)
def login(body: LoginRequest, db: DbSession = Depends(get_db)):
    email = body.email.strip().lower()
    user = db.scalar(select(User).where(User.email == email))
    valid = verify_password(body.password, user.password_hash if user else DUMMY_HASH)
    if not (user and valid):
        logger.warning(
            "Login failed: %s email=%s",
            "invalid password" if user else "unknown email", mask_email(email),
        )
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    logger.info("Login succeeded user_id=%s", user.id)
    return _token_pair(user)


@router.get("/demo-personas")
def demo_personas():
    """List the passwordless demo accounts offered by the frontend.

    Demo-only convenience endpoint. Returns email + display name + a short role
    label for each seeded persona.
    """
    from ..seed_users import DEMO_PERSONAS
    logger.info("Listing demo personas count=%d", len(DEMO_PERSONAS))
    return DEMO_PERSONAS


@router.post("/demo-login", response_model=TokenResponse)
def demo_login(body: DemoLoginRequest, db: DbSession = Depends(get_db)):
    """Issue a token pair for a demo account without a password.

    Demo-only: restricted to the small set of pre-seeded demo emails so it can't
    be used to log in as an arbitrary account.
    """
    from ..seed_users import DEMO_USERS

    allowed = {email for email, *_ in DEMO_USERS}
    email = body.email.strip().lower()
    if email not in allowed:
        logger.warning("Demo login rejected: not a demo account email=%s", mask_email(email))
        raise HTTPException(status_code=403, detail="Not a demo account.")

    user = db.scalar(select(User).where(User.email == email))
    if user is None:
        logger.error("Demo login failed: demo account not seeded email=%s", mask_email(email))
        raise HTTPException(status_code=404, detail="Demo account not seeded.")
    logger.info("Demo login succeeded user_id=%s", user.id)
    return _token_pair(user)


@router.post("/refresh", response_model=TokenResponse)
def refresh(body: RefreshRequest, db: DbSession = Depends(get_db)):
    try:
        claims = decode_token(body.refresh_token)
    except jwt.PyJWTError as exc:
        logger.warning("Refresh failed: invalid or expired token (%s)", type(exc).__name__)
        raise HTTPException(status_code=401, detail="Invalid or expired refresh token.") from exc

    if claims.get("type") != "refresh":
        logger.warning("Refresh failed: token type=%s is not refresh", claims.get("type"))
        raise HTTPException(status_code=401, detail="Not a refresh token.")

    user = db.get(User, int(claims["sub"]))
    if user is None or user.session_version != claims.get("sv"):
        logger.warning("Refresh failed: session revoked or user missing sub=%s", claims.get("sub"))
        raise HTTPException(status_code=401, detail="Session has been revoked.")

    logger.info("Refresh succeeded user_id=%s", user.id)
    return _token_pair(user)


@router.post("/verify", response_model=UserClaims)
def verify(body: VerifyRequest, db: DbSession = Depends(get_db)):
    """Validate an access token and return the user's current claims.

    The backend calls this on every protected request so that session
    revocation takes effect within one access-token TTL.
    """
    try:
        claims = decode_token(body.token)
    except jwt.PyJWTError as exc:
        logger.warning("Verify failed: invalid or expired token (%s)", type(exc).__name__)
        raise HTTPException(status_code=401, detail="Invalid or expired token.") from exc

    if claims.get("type") != "access":
        logger.warning("Verify failed: token type=%s is not access", claims.get("type"))
        raise HTTPException(status_code=401, detail="Not an access token.")

    user = db.get(User, int(claims["sub"]))
    if user is None or user.session_version != claims.get("sv"):
        logger.warning("Verify failed: session revoked or user missing sub=%s", claims.get("sub"))
        raise HTTPException(status_code=401, detail="Session has been revoked.")

    # Called on every protected request, so success is DEBUG to limit noise.
    logger.debug("Verify succeeded user_id=%s", user.id)
    return _user_claims(user)


@router.post("/revoke", status_code=204)
def revoke(body: RevokeRequest, db: DbSession = Depends(get_db)):
    """Bump session_version to invalidate all outstanding tokens for the user."""
    user = db.get(User, body.user_id)
    if user is None:
        logger.warning("Revoke failed: user not found user_id=%s", body.user_id)
        raise HTTPException(status_code=404, detail="User not found.")
    user.session_version += 1
    _commit(db, "revoke")
    logger.info("Revoke succeeded user_id=%s new_session_version=%s", user.id, user.session_version)


@router.get("/profile/{user_id}", response_model=ProfileResponse)
def get_profile(user_id: int, db: DbSession = Depends(get_db)):
    user = db.get(User, user_id)
    if user is None:
        logger.warning("Get profile failed: user not found user_id=%s", user_id)
        raise HTTPException(status_code=404, detail="User not found.")
    logger.info("Get profile succeeded user_id=%s", user_id)
    return ProfileResponse(
        user_id=user.id,
        email=user.email,
        display_name=user.display_name,
        photo_url=user.photo_url,
        location=user.location,
        bio=user.bio,
        interests=user.interests or [],
    )


@router.put("/profile/{user_id}", response_model=ProfileResponse)
def update_profile(user_id: int, body: UpdateProfileRequest, db: DbSession = Depends(get_db)):
    user = db.get(User, user_id)
    if user is None:
        logger.warning("Update profile failed: user not found user_id=%s", user_id)
        raise HTTPException(status_code=404, detail="User not found.")
    user.display_name = " ".join(body.display_name.split())
    user.photo_url = body.photo_url.strip()
    user.location = body.location.strip()
    user.bio = body.bio.strip()
    user.interests = body.interests
    _commit(db, "update_profile")
    logger.info("Update profile succeeded user_id=%s", user_id)
    return ProfileResponse(
        user_id=user.id,
        email=user.email,
        display_name=user.display_name,
        photo_url=user.photo_url,
        location=user.location,
        bio=user.bio,
        interests=user.interests or [],
    )


@router.get("/users", response_model=list[UserListItem])
def list_users(db: DbSession = Depends(get_db)):
    """Internal endpoint for the backend service to fetch all users for candidate mapping.

    In production this should be restricted to service-to-service calls only
    (e.g. via network policy or a shared service token).
    """
    from sqlalchemy import select as sa_select
    users = db.scalars(sa_select(User)).all()
    logger.info("Listing users count=%d", len(users))
    return [
        UserListItem(
            user_id=u.id, email=u.email, display_name=u.display_name,
            photo_url=u.photo_url or "", location=u.location or "",
            bio=u.bio or "", interests=u.interests or [],
        )
        for u in users
    ]

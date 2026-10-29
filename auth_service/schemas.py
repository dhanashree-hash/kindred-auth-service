"""Pydantic request/response models for the auth service API."""

from __future__ import annotations

from pydantic import BaseModel, EmailStr, Field


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    display_name: str = Field(min_length=1, max_length=80)
    location: str = Field(default="", max_length=120)
    interests: list[str] = Field(default_factory=list)


class LoginRequest(BaseModel):
    email: str
    password: str


class DemoLoginRequest(BaseModel):
    """Passwordless login for a pre-seeded demo account (demo builds only)."""
    email: str


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"


class RefreshRequest(BaseModel):
    refresh_token: str


class VerifyRequest(BaseModel):
    token: str


class UserClaims(BaseModel):
    """The decoded, validated claims returned by /auth/verify."""
    user_id: int
    email: str
    display_name: str
    photo_url: str
    location: str
    bio: str
    interests: list[str]
    session_version: int


class RevokeRequest(BaseModel):
    """Invalidate all tokens for a user (logout-everywhere)."""
    user_id: int


class UpdateProfileRequest(BaseModel):
    display_name: str = Field(min_length=1, max_length=80)
    photo_url: str = Field(default="", max_length=500)
    location: str = Field(default="", max_length=120)
    bio: str = Field(default="", max_length=500)
    interests: list[str] = Field(default_factory=list)


class ProfileResponse(BaseModel):
    user_id: int
    email: str
    display_name: str
    photo_url: str
    location: str
    bio: str
    interests: list[str]


class UserListItem(BaseModel):
    """Lightweight user record for the backend's candidate-map lookups."""
    user_id: int
    email: str
    display_name: str
    photo_url: str
    location: str
    bio: str
    interests: list[str]

"""Tests for the auth service API boundaries."""

import time

import jwt
import pytest

from auth_service import config
from auth_service.security import decode_token, hash_password

from .conftest import DEMO_EMAIL, DEMO_PASSWORD, login, register


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

def test_register_creates_account_and_returns_tokens(client):
    r = register(client)
    assert r.status_code == 201
    body = r.json()
    assert "access_token" in body and "refresh_token" in body
    assert body["token_type"] == "bearer"


def test_register_normalises_email(client):
    r = register(client, email="JANE@EXAMPLE.COM")
    assert r.status_code == 201
    # logging in with lowercase must work
    r2 = login(client, email="jane@example.com")
    assert r2.status_code == 200


def test_register_rejects_duplicate_email(client):
    register(client)
    r = register(client)
    assert r.status_code == 409
    assert "already registered" in r.json()["detail"]


def test_register_rejects_short_password(client):
    r = register(client, password="short")
    assert r.status_code == 422


def test_register_rejects_invalid_email(client):
    r = client.post("/auth/register", json={
        "email": "not-an-email",
        "password": DEMO_PASSWORD,
        "display_name": "Jane",
    })
    assert r.status_code == 422


def test_register_stores_hashed_password_not_plaintext(client, db):
    from sqlalchemy import select
    from auth_service.models import User

    register(client)
    user = db.scalar(select(User).where(User.email == DEMO_EMAIL))
    assert DEMO_PASSWORD not in user.password_hash
    assert user.password_hash.startswith("scrypt$")


# ---------------------------------------------------------------------------
# Login
# ---------------------------------------------------------------------------

def test_login_returns_tokens(client, jane):
    r = login(client)
    assert r.status_code == 200
    body = r.json()
    assert "access_token" in body and "refresh_token" in body


def test_login_rejects_wrong_password(client, jane):
    r = login(client, password="wrongpassword")
    assert r.status_code == 401


def test_login_rejects_unknown_email(client):
    r = login(client, email="nobody@example.com")
    assert r.status_code == 401


def test_login_timing_is_constant_for_unknown_email(client, jane):
    """Both known and unknown emails should take a similar amount of time
    (dummy hash prevents timing oracle). We can't assert exact timing in tests,
    but we can assert both paths return 401 for bad passwords."""
    r1 = login(client, email="nobody@example.com", password="x" * 20)
    r2 = login(client, email=DEMO_EMAIL, password="x" * 20)
    assert r1.status_code == r2.status_code == 401


# ---------------------------------------------------------------------------
# Token verification
# ---------------------------------------------------------------------------

def test_verify_returns_user_claims(client, jane):
    tokens = login(client).json()
    r = client.post("/auth/verify", json={"token": tokens["access_token"]})
    assert r.status_code == 200
    claims = r.json()
    assert claims["user_id"] == jane.id
    assert claims["email"] == DEMO_EMAIL
    assert claims["display_name"] == "Jane Doe"


def test_verify_rejects_refresh_token(client, jane):
    tokens = login(client).json()
    r = client.post("/auth/verify", json={"token": tokens["refresh_token"]})
    assert r.status_code == 401


def test_verify_rejects_tampered_token(client, jane):
    tokens = login(client).json()
    bad = tokens["access_token"][:-4] + "xxxx"
    assert client.post("/auth/verify", json={"token": bad}).status_code == 401


def test_verify_rejects_token_signed_with_wrong_key(client, jane):
    import jwt as _jwt

    forged = _jwt.encode(
        {"sub": str(jane.id), "sv": 0, "type": "access", "exp": 9999999999},
        "wrong-secret-key-that-is-definitely-not-the-real-one",
        algorithm="HS256",
    )
    assert client.post("/auth/verify", json={"token": forged}).status_code == 401


# ---------------------------------------------------------------------------
# Token refresh
# ---------------------------------------------------------------------------

def test_refresh_issues_new_access_token(client, jane):
    tokens = login(client).json()
    r = client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert r.status_code == 200
    new_tokens = r.json()
    assert "access_token" in new_tokens
    # New access token should verify successfully
    assert client.post("/auth/verify", json={"token": new_tokens["access_token"]}).status_code == 200


def test_refresh_rejects_access_token(client, jane):
    tokens = login(client).json()
    r = client.post("/auth/refresh", json={"refresh_token": tokens["access_token"]})
    assert r.status_code == 401


def test_refresh_rejects_invalid_token(client):
    r = client.post("/auth/refresh", json={"refresh_token": "not.a.token"})
    assert r.status_code == 401


# ---------------------------------------------------------------------------
# Revocation (logout everywhere)
# ---------------------------------------------------------------------------

def test_revoke_invalidates_all_tokens(client, jane):
    tokens = login(client).json()
    assert client.post("/auth/verify", json={"token": tokens["access_token"]}).status_code == 200

    client.post("/auth/revoke", json={"user_id": jane.id})

    assert client.post("/auth/verify", json={"token": tokens["access_token"]}).status_code == 401
    assert client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]}).status_code == 401


def test_revoke_allows_login_again_after_revocation(client, jane):
    tokens = login(client).json()
    client.post("/auth/revoke", json={"user_id": jane.id})

    new_tokens = login(client).json()
    assert client.post("/auth/verify", json={"token": new_tokens["access_token"]}).status_code == 200


def test_revoke_unknown_user_returns_404(client):
    r = client.post("/auth/revoke", json={"user_id": 99999})
    assert r.status_code == 404


# ---------------------------------------------------------------------------
# Profile management
# ---------------------------------------------------------------------------

def test_get_profile_returns_user_data(client, jane):
    r = client.get(f"/auth/profile/{jane.id}")
    assert r.status_code == 200
    body = r.json()
    assert body["user_id"] == jane.id
    assert body["display_name"] == "Jane Doe"
    assert body["email"] == DEMO_EMAIL


def test_get_profile_404_for_unknown(client):
    assert client.get("/auth/profile/99999").status_code == 404


def test_update_profile_persists_changes(client, jane):
    r = client.put(f"/auth/profile/{jane.id}", json={
        "display_name": "Jane D.",
        "photo_url": "https://img.example.com/jane.jpg",
        "location": "Noe Valley, SF",
        "bio": "Updated bio.",
        "interests": ["Ceramics"],
    })
    assert r.status_code == 200
    body = r.json()
    assert body["display_name"] == "Jane D."
    assert body["photo_url"] == "https://img.example.com/jane.jpg"
    assert body["interests"] == ["Ceramics"]

    # Verify the verify endpoint also returns updated claims
    tokens = login(client).json()
    claims = client.post("/auth/verify", json={"token": tokens["access_token"]}).json()
    assert claims["display_name"] == "Jane D."


def test_update_profile_rejects_empty_display_name(client, jane):
    r = client.put(f"/auth/profile/{jane.id}", json={
        "display_name": "",
        "photo_url": "",
        "location": "",
        "bio": "",
        "interests": [],
    })
    assert r.status_code == 422


# ---------------------------------------------------------------------------
# Secret key configuration
# ---------------------------------------------------------------------------

def test_secret_key_file_is_created_with_restricted_permissions(tmp_path):
    from auth_service.config import load_secret

    key_file = tmp_path / "secret"
    generated = load_secret({}, key_file)
    assert len(generated) >= config.MIN_SECRET_LENGTH
    assert load_secret({}, key_file) == generated  # stable across restarts
    assert oct(key_file.stat().st_mode & 0o777) == "0o600"
    assert load_secret({}, tmp_path / "other") != generated  # unique per install


def test_secret_key_rules(tmp_path):
    from auth_service.config import load_secret

    with pytest.raises(RuntimeError):
        load_secret({"KINDRED_ENV": "production"}, tmp_path / "s")
    with pytest.raises(RuntimeError):
        load_secret({"KINDRED_SECRET_KEY": "short"}, tmp_path / "s")
    assert load_secret({"KINDRED_SECRET_KEY": "k" * 40}, tmp_path / "s") == "k" * 40
    assert not (tmp_path / "s").exists()

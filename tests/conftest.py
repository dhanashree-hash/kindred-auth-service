import os

os.environ.setdefault("KINDRED_SECRET_KEY", "test-secret-key-for-auth-service-suite-01")

import pytest
from fastapi.testclient import TestClient

from auth_service.main import create_app
from auth_service.security import hash_password
from auth_service.models import User

DEMO_PASSWORD = "kindred-demo"
DEMO_EMAIL = "jane@example.com"


@pytest.fixture
def app(tmp_path):
    # Disable demo seeding so tests start from an empty database.
    _app = create_app(f"sqlite:///{tmp_path / 'auth_test.db'}", seed=False)
    with TestClient(_app):  # runs lifespan: creates tables
        yield _app


@pytest.fixture
def client(app):
    return TestClient(app, follow_redirects=False)


@pytest.fixture
def db(app):
    with app.state.sessionmaker() as session:
        yield session


@pytest.fixture
def jane(app, db):
    """A pre-seeded user."""
    user = User(
        email=DEMO_EMAIL,
        password_hash=hash_password(DEMO_PASSWORD),
        display_name="Jane Doe",
        location="Mission District, SF",
        interests=["Watercolor", "Ceramics"],
        bio="New to the neighborhood.",
    )
    db.add(user)
    db.commit()
    return user


def register(client, email=DEMO_EMAIL, password=DEMO_PASSWORD, display_name="Jane Doe"):
    return client.post("/auth/register", json={
        "email": email,
        "password": password,
        "display_name": display_name,
    })


def login(client, email=DEMO_EMAIL, password=DEMO_PASSWORD):
    return client.post("/auth/login", json={"email": email, "password": password})

"""Seed demo user accounts for the auth service.

These are the passwordless demo personas used by the frontend's "quick sign in"
buttons. Each represents a different state in the app so a reviewer can explore
the product from several angles without creating accounts.

    jane@example.com   — receives a pending pair request (can accept + reveal)
    priya@example.com  — has sent a pending pair request (can withdraw)
    maya@example.com   — a member with an existing booking

Seeding is idempotent: if any user already exists, nothing is inserted.
"""

from __future__ import annotations

import logging

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from .models import User
from .security import hash_password

# All demo accounts share this password, but the demo-login flow doesn't require
# it — it's only here so the accounts are also usable via the normal login form.
logger = logging.getLogger("auth_service.seed")

DEMO_PASSWORD = "kindred-demo"

# (email, display name, location, interests, bio)
DEMO_USERS = [
    ("jane@example.com", "Jane Doe", "Mission District, SF", ["Watercolor", "Ceramics"],
     "New to the neighborhood and learning to slow down with a brush."),
    ("priya@example.com", "Priya Shah", "Valencia Street, SF", ["Ceramics", "Watercolor"],
     "Took one pottery class years ago and still thinks about it."),
    ("maya@example.com", "Maya Torres", "Mission District, SF", ["Watercolor", "Collage"],
     "Sunday painter, prefers quiet studios and strong coffee."),
]

# Emails exposed to the frontend for the quick sign-in buttons, with a short
# role label describing what each persona demonstrates.
DEMO_PERSONAS = [
    {"email": "jane@example.com", "name": "Jane Doe", "role": "Has an incoming pair request"},
    {"email": "priya@example.com", "name": "Priya Shah", "role": "Sent a pending pair request"},
    {"email": "maya@example.com", "name": "Maya Torres", "role": "Member with a booking"},
]


def seed_users(db: DbSession) -> dict[str, int]:
    """Insert demo users if the table is empty. Returns an email → id map of all
    demo users (whether newly created or already present)."""
    if db.scalar(select(User.id).limit(1)) is None:
        pw = hash_password(DEMO_PASSWORD)
        db.add_all(
            User(email=email, password_hash=pw, display_name=name,
                 location=loc, interests=interests, bio=bio)
            for email, name, loc, interests, bio in DEMO_USERS
        )
        try:
            db.commit()
        except Exception:
            db.rollback()
            logger.exception("Seeding demo users failed")
            raise
        logger.info("Seeded demo users count=%d", len(DEMO_USERS))
    else:
        logger.info("Seeding skipped: users already exist")

    rows = db.execute(
        select(User.email, User.id).where(
            User.email.in_([email for email, *_ in DEMO_USERS])
        )
    ).all()
    return {email: uid for email, uid in rows}

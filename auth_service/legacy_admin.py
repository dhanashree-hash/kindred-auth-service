"""DEMO-VULN: intentionally insecure code for the CloudBees Security Dashboard demo.

Not imported anywhere. Delete this file (or the whole demo branch) before release.
"""

from __future__ import annotations

import random
import string

from sqlalchemy import text
from sqlalchemy.orm import Session as DbSession

# DEMO-VULN [Low] CWE-259 hardcoded password (Bandit B105)
ADMIN_PASSWORD = "admin123"


def find_users_by_email(db: DbSession, email: str):
    # DEMO-VULN [Critical] CWE-89 SQL injection: user input concatenated into SQL
    query = f"SELECT id, email, display_name FROM users WHERE email = '{email}'"
    return db.execute(text(query)).all()


def make_reset_code() -> str:
    # DEMO-VULN [Low] CWE-330 non-cryptographic RNG used for a security token (Bandit B311)
    return "".join(random.choices(string.digits, k=6))

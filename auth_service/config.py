import os
import secrets
from collections.abc import Mapping
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

ENV = os.getenv("KINDRED_ENV", "development")
DATABASE_URL = os.getenv("AUTH_DATABASE_URL", f"sqlite:///{BASE_DIR / 'auth.db'}")

# Seed the passwordless demo user accounts on startup. On by default outside
# production; override with KINDRED_SEED_DEMO=1 to enable it in a demo deploy.
SEED_DEMO = os.getenv("KINDRED_SEED_DEMO", "1" if ENV != "production" else "0") == "1"

LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")

MIN_SECRET_LENGTH = 32

# Access tokens are short-lived; refresh tokens last longer and can be revoked
# by bumping session_version on the User row.
ACCESS_TOKEN_EXPIRE_SECONDS = int(os.getenv("ACCESS_TOKEN_EXPIRE_SECONDS", "900"))   # 15 min
REFRESH_TOKEN_EXPIRE_SECONDS = int(os.getenv("REFRESH_TOKEN_EXPIRE_SECONDS", str(60 * 60 * 24 * 14)))  # 14 days

# Algorithm used to sign JWTs.
JWT_ALGORITHM = "HS256"


def load_secret(environ: Mapping[str, str] = os.environ, path: Path = BASE_DIR / ".auth_secret") -> str:
    """The key that signs JWTs and derives privacy aliases.

    Production must supply KINDRED_SECRET_KEY. Elsewhere, a random key is
    generated once and persisted in a 0600 file so tokens survive restarts.
    """
    key = environ.get("KINDRED_SECRET_KEY")
    if key:
        if len(key) < MIN_SECRET_LENGTH:
            raise RuntimeError(f"KINDRED_SECRET_KEY must be at least {MIN_SECRET_LENGTH} characters.")
        return key
    if environ.get("KINDRED_ENV", "development") == "production":
        raise RuntimeError("Set KINDRED_SECRET_KEY before running in production.")
    while True:
        try:
            existing = path.read_text().strip()
            if existing:
                return existing
            continue
        except FileNotFoundError:
            pass
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            continue
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_urlsafe(48))


SECRET_KEY = load_secret()

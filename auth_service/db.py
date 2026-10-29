from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker


class Base(DeclarativeBase):
    pass


def make_engine(url: str) -> Engine:
    kwargs = {"connect_args": {"check_same_thread": False}} if url.startswith("sqlite") else {}
    engine = create_engine(url, **kwargs)
    if url.startswith("sqlite"):

        @event.listens_for(engine, "connect")
        def _sqlite_pragmas(conn, _):
            cur = conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA journal_mode=WAL")
            cur.close()

    return engine


def ensure_columns(engine: Engine) -> None:
    """Add columns introduced after a database was first created."""
    if "users" in inspect(engine).get_table_names():
        have = {c["name"] for c in inspect(engine).get_columns("users")}
        if "session_version" not in have:
            with engine.begin() as conn:
                conn.execute(
                    text("ALTER TABLE users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 0")
                )


def make_sessionmaker(engine: Engine) -> sessionmaker:
    return sessionmaker(bind=engine, expire_on_commit=False)

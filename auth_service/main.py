from contextlib import asynccontextmanager

from fastapi import FastAPI

from . import config
from .db import Base, ensure_columns, make_engine, make_sessionmaker
from .routers import auth


def create_app(database_url: str | None = None, seed: bool | None = None) -> FastAPI:
    engine = make_engine(database_url or config.DATABASE_URL)
    sessionmaker = make_sessionmaker(engine)
    should_seed = config.SEED_DEMO if seed is None else seed

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        Base.metadata.create_all(engine)
        ensure_columns(engine)
        if should_seed:
            from .seed_users import seed_users
            with sessionmaker() as db:
                seed_users(db)
        yield
        engine.dispose()

    app = FastAPI(title="Kindred Auth Service", lifespan=lifespan)
    app.state.sessionmaker = sessionmaker
    app.include_router(auth.router)

    @app.get("/health", include_in_schema=False)
    def health():
        return {"status": "ok"}

    return app


app = create_app()

# AWS Lambda entry point (API Gateway proxy → ASGI via Mangum).
from mangum import Mangum  # noqa: E402

handler = Mangum(app)

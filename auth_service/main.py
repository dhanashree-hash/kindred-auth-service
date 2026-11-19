import logging
import time
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request

from . import config
from .db import Base, ensure_columns, make_engine, make_sessionmaker
from .logging_config import configure_logging
from .routers import auth

configure_logging()
logger = logging.getLogger("auth_service.main")


def create_app(database_url: str | None = None, seed: bool | None = None) -> FastAPI:
    engine = make_engine(database_url or config.DATABASE_URL)
    sessionmaker = make_sessionmaker(engine)
    should_seed = config.SEED_DEMO if seed is None else seed

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        logger.info(
            "Startup: env=%s db_dialect=%s seed_demo=%s log_level=%s",
            config.ENV, engine.dialect.name, should_seed, config.LOG_LEVEL,
        )
        try:
            Base.metadata.create_all(engine)
            ensure_columns(engine)
            if should_seed:
                from .seed_users import seed_users
                with sessionmaker() as db:
                    seed_users(db)
        except Exception:
            logger.exception("Startup failed")
            raise
        logger.info("Startup complete")
        yield
        logger.info("Shutdown: disposing database engine")
        engine.dispose()

    app = FastAPI(title="Kindred Auth Service", lifespan=lifespan)
    app.state.sessionmaker = sessionmaker
    app.include_router(auth.router)

    @app.middleware("http")
    async def log_requests(request: Request, call_next):
        request_id = request.headers.get("x-request-id") or uuid.uuid4().hex[:12]
        client = request.client.host if request.client else "-"
        start = time.perf_counter()
        logger.info(
            "Request start id=%s %s %s client=%s",
            request_id, request.method, request.url.path, client,
        )
        try:
            response = await call_next(request)
        except Exception:
            elapsed_ms = (time.perf_counter() - start) * 1000
            logger.exception(
                "Request failed (unhandled) id=%s %s %s duration_ms=%.1f",
                request_id, request.method, request.url.path, elapsed_ms,
            )
            raise
        elapsed_ms = (time.perf_counter() - start) * 1000
        level = (
            logging.ERROR if response.status_code >= 500
            else logging.WARNING if response.status_code >= 400
            else logging.INFO
        )
        logger.log(
            level, "Request end id=%s %s %s status=%d duration_ms=%.1f",
            request_id, request.method, request.url.path, response.status_code, elapsed_ms,
        )
        response.headers["x-request-id"] = request_id
        return response

    @app.get("/health", include_in_schema=False)
    def health():
        return {"status": "ok"}

    return app


app = create_app()

# AWS Lambda entry point (API Gateway proxy → ASGI via Mangum).
from mangum import Mangum  # noqa: E402

handler = Mangum(app)

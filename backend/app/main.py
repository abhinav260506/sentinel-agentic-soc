from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.config import settings
from app.core.logging import setup_logging, get_logger
from app.core.middleware import (
    CorrelationIdMiddleware,
    RequestLoggingMiddleware,
    RateLimitMiddleware,
)
from app.core.exceptions import (
    SOCPlatformException,
    soc_exception_handler,
    http_exception_handler,
    validation_exception_handler,
    generic_exception_handler,
)
from app.api.v1.router import api_router
from app.api.v1.endpoints.health import liveness_probe, readiness_probe
from app.db.session import SessionLocal
from app.db.init_db import init_db

# Initialize structured logging
setup_logging()
logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan manager: sets up DB and graceful shutdown."""
    logger.info(f"Starting {settings.PROJECT_NAME} [ENV={settings.ENVIRONMENT}]")
    try:
        db = SessionLocal()
        init_db(db)
        db.close()
    except Exception as e:
        logger.error(f"Error during database initialization: {e}")
    yield
    logger.info(f"Shutting down {settings.PROJECT_NAME}")


app = FastAPI(
    title=settings.PROJECT_NAME,
    description=(
        "Production-grade, AI-native Security Operations Center platform combining "
        "deterministic detection, ML, threat intelligence, and specialized autonomous agents."
    ),
    version="1.0.0",
    openapi_url=f"{settings.API_V1_STR}/openapi.json",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

# 1. Attach Exception Handlers
app.add_exception_handler(SOCPlatformException, soc_exception_handler)
app.add_exception_handler(StarletteHTTPException, http_exception_handler)
app.add_exception_handler(RequestValidationError, validation_exception_handler)
app.add_exception_handler(Exception, generic_exception_handler)

# 2. Attach Middlewares (Order: RateLimit -> Logging -> CorrelationId -> CORS)
app.add_middleware(RateLimitMiddleware, max_requests=settings.RATE_LIMIT_PER_MINUTE)
app.add_middleware(RequestLoggingMiddleware)
app.add_middleware(CorrelationIdMiddleware)

if settings.BACKEND_CORS_ORIGINS:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[str(origin) for origin in settings.BACKEND_CORS_ORIGINS],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=["X-Request-ID"],
    )

# 3. Mount Root Probes
app.add_api_route("/healthz", liveness_probe, methods=["GET"], tags=["System Health"])
app.add_api_route("/readyz", readiness_probe, methods=["GET"], tags=["System Health"])

# 4. Mount API v1 Router
app.include_router(api_router, prefix=settings.API_V1_STR)


@app.get("/", tags=["System Health"])
def root_redirect():
    return {
        "platform": settings.PROJECT_NAME,
        "version": "1.0.0",
        "docs_url": "/docs",
        "api_v1": settings.API_V1_STR,
    }

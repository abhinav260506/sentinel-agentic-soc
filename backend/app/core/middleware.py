import time
import uuid
from typing import Callable, Dict, Tuple
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response
from .logging import correlation_id_ctx, get_logger
from .config import settings
from .exceptions import create_error_response

logger = get_logger(__name__)


class CorrelationIdMiddleware(BaseHTTPMiddleware):
    """
    Ensures every HTTP request has an X-Request-ID for end-to-end tracing across distributed components.
    """
    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        req_id = request.headers.get("X-Request-ID")
        if not req_id:
            req_id = str(uuid.uuid4())

        token = correlation_id_ctx.set(req_id)
        try:
            response = await call_next(request)
            response.headers["X-Request-ID"] = req_id
            return response
        finally:
            correlation_id_ctx.reset(token)


class RequestLoggingMiddleware(BaseHTTPMiddleware):
    """
    Structured logging of all incoming HTTP requests and response performance metrics.
    """
    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        start_time = time.perf_counter()
        response = await call_next(request)
        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)

        # Skip spammy health check polling from access logs
        if request.url.path not in ["/healthz", "/readyz"]:
            logger.info(
                f"{request.method} {request.url.path} -> Status: {response.status_code} ({duration_ms}ms)"
            )
        return response


class RateLimitMiddleware(BaseHTTPMiddleware):
    """
    In-memory sliding window rate limiter per client IP.
    """
    def __init__(self, app, max_requests: int = settings.RATE_LIMIT_PER_MINUTE, window_seconds: int = 60):
        super().__init__(app)
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        # client_ip -> (request_count, window_start_time)
        self.clients: Dict[str, Tuple[int, float]] = {}

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        # Whitelist health checks and documentation endpoints
        if request.url.path in ["/healthz", "/readyz", "/docs", "/redoc", "/openapi.json"]:
            return await call_next(request)

        client_ip = request.client.host if request.client else "unknown"
        current_time = time.time()

        if client_ip in self.clients:
            count, window_start = self.clients[client_ip]
            if current_time - window_start < self.window_seconds:
                if count >= self.max_requests:
                    logger.warning(f"Rate limit exceeded for client IP: {client_ip}")
                    return create_error_response(
                        status_code=429,
                        code="RATE_LIMIT_EXCEEDED",
                        message=f"Rate limit exceeded: maximum {self.max_requests} requests per minute.",
                    )
                self.clients[client_ip] = (count + 1, window_start)
            else:
                self.clients[client_ip] = (1, current_time)
        else:
            self.clients[client_ip] = (1, current_time)

        # Cleanup old entries periodically if map grows too large
        if len(self.clients) > 10000:
            self.clients = {
                ip: (cnt, start)
                for ip, (cnt, start) in self.clients.items()
                if current_time - start < self.window_seconds
            }

        return await call_next(request)

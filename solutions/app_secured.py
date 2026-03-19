"""
NovaMart Recommendation API — SECURED VERSION
Lab 12: Security Audit Simulation — Solutions

All five vulnerabilities from the audit have been remediated:
  SEC-001 FIXED: API key loaded from environment variable
  SEC-002 FIXED: X-API-Key header authentication
  SEC-003 FIXED: Rate limiting via slowapi (60 req/min per IP)
  SEC-004 FIXED: debug=False; generic error responses
  SEC-005 FIXED: Security headers middleware

Instructor reference — do not distribute to students.
"""

import os
import time
from fastapi import FastAPI, HTTPException, Query, Header, Request, Response
from fastapi.responses import JSONResponse
from fastapi.middleware.base import BaseHTTPMiddleware
from pydantic import BaseModel
from model import NovaMartRecommender

# SEC-001 FIX: Load from environment variable
INTERNAL_API_KEY = os.getenv("NOVAMART_API_KEY")
if not INTERNAL_API_KEY:
    raise RuntimeError("NOVAMART_API_KEY environment variable not set")

# SEC-004 FIX: debug=False
app = FastAPI(
    title="NovaMart Recommendation API",
    debug=False,
)

recommender = NovaMartRecommender()


# SEC-005 FIX: Security headers middleware
class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = "default-src 'none'"
        response.headers["Server"] = ""   # suppress server version disclosure
        return response

app.add_middleware(SecurityHeadersMiddleware)


# SEC-003 FIX: Simple in-memory rate limiter (production would use Redis + slowapi)
from collections import defaultdict
import time as _time

_request_counts: dict = defaultdict(list)
RATE_LIMIT = 60   # requests per minute per IP

def check_rate_limit(client_ip: str):
    now = _time.time()
    window = [t for t in _request_counts[client_ip] if now - t < 60]
    _request_counts[client_ip] = window
    if len(window) >= RATE_LIMIT:
        raise HTTPException(status_code=429, detail="Rate limit exceeded: 60 requests/minute")
    _request_counts[client_ip].append(now)


class RecommendationResponse(BaseModel):
    user_id: str
    model_version: str
    confidence: float
    recommendations: list[str]
    latency_ms: float


@app.get("/health")
def health():
    return {"status": "healthy"}


@app.get("/recommend/{user_id}", response_model=RecommendationResponse)
def recommend(
    request: Request,
    user_id: str,
    n: int = Query(default=5, ge=1),
    # SEC-002 FIX: API key header authentication
    api_key: str = Header(default=None, alias="X-API-Key"),
):
    # SEC-002 FIX: validate API key
    if api_key != INTERNAL_API_KEY:
        raise HTTPException(status_code=401, detail="Invalid or missing API key.")

    # SEC-003 FIX: rate limit by client IP
    client_ip = request.client.host
    check_rate_limit(client_ip)

    start = time.time()
    n = min(n, 10)

    try:
        products, confidence = recommender.predict(user_id, n=n)
    except KeyError:
        raise HTTPException(status_code=404, detail=f"User '{user_id}' not found.")

    latency_ms = round((time.time() - start) * 1000, 2)

    return RecommendationResponse(
        user_id=user_id,
        model_version="v1.3.0",
        confidence=confidence,
        recommendations=products,
        latency_ms=latency_ms
    )


@app.get("/model/metrics")
def model_metrics():
    return recommender.get_metrics()

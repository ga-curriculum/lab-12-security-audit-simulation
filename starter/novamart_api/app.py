"""
NovaMart Recommendation API — VULNERABLE VERSION
Lab 12: Security Audit Simulation

This file contains INTENTIONAL security vulnerabilities for the audit exercise.
Students identify them by reading the ZAP and Dependabot reports, then fix them.

Vulnerability inventory (do not share with students before the lab):
  SEC-001: Hardcoded API key (Task 1)
  SEC-002: No authentication on /recommend (Task 2a)
  SEC-003: No rate limiting (Task 2b)
  SEC-004: Full traceback in error responses — debug=True (Task 2c)
  SEC-005: Missing security headers (Task 2d)

DO NOT USE IN PRODUCTION.
"""

import os
import time
import random
from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel
from model import NovaMartRecommender

# ─────────────────────────────────────────────────────────────────────────────
# SEC-001: HARDCODED API KEY — Task 1
# This key should be loaded from an environment variable or secrets manager,
# never committed to source control.
# GitHub Secret Scanning will detect and block this pattern.
# ─────────────────────────────────────────────────────────────────────────────
INTERNAL_API_KEY = "sk-novamart-prod-a8f3d291bc4e5f60"   # VULNERABILITY

# TODO (Task 1): Replace the hardcoded key above with:
#   INTERNAL_API_KEY = os.getenv("NOVAMART_API_KEY")
# Then ensure the key is set as an environment variable or GitHub Secret,
# never written in the source file.

# SEC-004: debug=True exposes full tracebacks in HTTP responses — Task 2c
app = FastAPI(
    title="NovaMart Recommendation API",
    debug=True,   # VULNERABILITY — set to False in production
)

recommender = NovaMartRecommender()


class RecommendationResponse(BaseModel):
    user_id: str
    model_version: str
    confidence: float
    recommendations: list[str]
    latency_ms: float


@app.get("/health")
def health():
    return {"status": "healthy"}


# ─────────────────────────────────────────────────────────────────────────────
# SEC-002: NO AUTHENTICATION — Task 2a
# This endpoint accepts requests from anyone with no token validation.
# ZAP finding: ZAP-001 — Missing Authentication for Critical Function.
# ─────────────────────────────────────────────────────────────────────────────
# SEC-003: NO RATE LIMITING — Task 2b
# An attacker can send unlimited requests, causing DoS and GPU cost explosion.
# ZAP finding: ZAP-002 — No Rate Limiting on Inference Endpoint.
# ─────────────────────────────────────────────────────────────────────────────
@app.get("/recommend/{user_id}", response_model=RecommendationResponse)
def recommend(
    user_id: str,
    n: int = Query(default=5, ge=1),
    # TODO (Task 2a): Add API key header authentication.
    # Add: api_key: str = Header(default=None, alias="X-API-Key")
    # Then validate: if api_key != INTERNAL_API_KEY: raise HTTPException(401)
):
    """
    Generate product recommendations for a user.
    VULNERABLE: no authentication, no rate limiting.
    """
    start = time.time()
    n = min(n, 10)

    try:
        products, confidence = recommender.predict(user_id, n=n)
    except KeyError:
        raise HTTPException(status_code=404,
                            detail=f"User '{user_id}' not found.")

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

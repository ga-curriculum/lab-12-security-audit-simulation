# Lab 12: Security Audit Simulation
**Course:** AI Systems Engineering & Reliability  
**Unit:** 4 — Security and Performance  
**Week:** 6, Class 12  
**Lab Time:** 60 minutes  

---

## Scenario Continuation: NovaMart AI Recommendation Engine

A security audit was run against the NovaMart ML API before this week's deployment.
Two automated scans were performed and their results are in the `data/` directory:
1. **OWASP ZAP active scan** — probed the running API for web vulnerabilities
2. **pip-audit (Dependabot equivalent)** — scanned `requirements.txt` for CVEs

Your tasks:
- Fix five vulnerabilities in the starter `app.py` (Tasks 1–2)
- Add a four-stage DevSecOps pipeline to GitHub Actions (Task 3)
- Triage the scan reports, compute a security posture score, and produce a
  prioritised remediation plan (notebook Parts 1–3)

---

## Lab Objectives

By the end of this lab you will be able to:
- Identify and fix hardcoded credentials, missing authentication, and missing security headers
- Read and triage OWASP ZAP findings and Dependabot CVE reports
- Configure a DevSecOps CI pipeline with secret scanning, dependency audit, and static analysis
- Distinguish false-positive CVEs from real risks and write a suppression justification

---

## Lab Format

**Component A — Code Fixes (Tasks 1–2, ~20 min)**  
Fix five security vulnerabilities in `starter/novamart_api/app.py`.

**Component B — CI Security Pipeline (Task 3, ~15 min)**  
Complete three TODO stages in `starter/.github/workflows/security-scan.yml`.

**Component C — Audit Analysis (notebook, ~25 min)**  
Parse the pre-collected scan reports, prioritise findings, and write the remediation plan.

---

## Deliverables

| # | Deliverable |
|---|------------|
| 1 | Fixed `app.py` with all five vulnerabilities remediated |
| 2 | Completed `security-scan.yml` with Stages 1–3 configured |
| 3 | Notebook Parts 1–3 including remediation plan and false-positive identification |

---

## File Structure

```
lab12/
├── README.md
├── requirements.txt
├── lab12_security_audit_problems.ipynb
├── lab12_security_audit_solutions.ipynb     ← instructor only
├── starter/
│   ├── .github/workflows/security-scan.yml  ← Task 3 (3 TODOs)
│   └── novamart_api/
│       ├── app.py                            ← Tasks 1–2 (5 vulnerabilities)
│       └── requirements.txt                  ← vulnerable versions
├── solutions/
│   ├── app_secured.py
│   └── security-scan.yml
└── data/
    ├── zap_scan_report.json                  ← 5 ZAP findings
    └── dependabot_cve_report.json            ← 4 CVEs (1 false positive)
```

---

## Security Vulnerability Reference

The starter `app.py` contains five intentional vulnerabilities:

| ID | Location | Description | ZAP/CVE Finding |
|----|----------|-------------|-----------------|
| SEC-001 | `INTERNAL_API_KEY = "sk-..."` | Hardcoded API key | GitHub Secret Scanning |
| SEC-002 | `/recommend` route | No authentication | ZAP-001 |
| SEC-003 | `/recommend` route | No rate limiting | ZAP-002 |
| SEC-004 | `FastAPI(debug=True)` | Full tracebacks in responses | ZAP-004 |
| SEC-005 | (missing middleware) | Missing security headers | ZAP-005 |

---

## Component A: Fix the Vulnerabilities

### Task 1 — Fix SEC-001: Hardcoded API Key

Replace the hardcoded string with an environment variable:

```python
# Before (VULNERABLE):
INTERNAL_API_KEY = "sk-novamart-prod-a8f3d291bc4e5f60"

# After (SECURE):
INTERNAL_API_KEY = os.getenv("NOVAMART_API_KEY")
if not INTERNAL_API_KEY:
    raise RuntimeError("NOVAMART_API_KEY environment variable not set")
```

Set the key locally: `export NOVAMART_API_KEY=your-test-key`

### Task 2 — Fix SEC-002 through SEC-005

**Task 2a — Authentication (SEC-002):**
Add an `X-API-Key` header check to the `/recommend` route:
```python
api_key: str = Header(default=None, alias="X-API-Key")
# At the top of the route:
if api_key != INTERNAL_API_KEY:
    raise HTTPException(status_code=401, detail="Invalid or missing API key.")
```

**Task 2b — Rate Limiting (SEC-003):**
Implement a simple per-IP rate limit (60 requests/minute). Return HTTP 429 when exceeded.
Hint: use a `defaultdict(list)` to track request timestamps per IP.

**Task 2c — Debug Mode (SEC-004):**
Change `FastAPI(debug=True)` to `FastAPI(debug=False)`.

**Task 2d — Security Headers (SEC-005):**
Add a middleware class that sets `X-Content-Type-Options`, `X-Frame-Options`,
`Content-Security-Policy`, and suppresses the `Server` header.
See `solutions/app_secured.py` for the complete `SecurityHeadersMiddleware`.

---

## Component B: Security CI Pipeline

### Task 3 — Complete `security-scan.yml`

Three stages need TODO blocks filled in:

**Task 3a — Secret Scanning (Stage 1):**
```yaml
- name: Stage 1 — Secret Scanning
  uses: trufflesecurity/trufflehog@main
  with:
    path: ./
    base: ${{ github.event.repository.default_branch }}
    head: HEAD
    extra_args: --only-verified
```

> **Note:** `truffleHog` is the open-source equivalent of GitHub Secret Scanning
> and works on all GitHub plans (including free). GitHub's native Secret Scanning
> requires GitHub Advanced Security (paid).

**Task 3b — Dependency CVE Audit (Stage 2):**
```bash
pip install pip-audit --quiet
pip-audit -r starter/novamart_api/requirements.txt --format json
# Fail the build on CRITICAL or HIGH CVEs
```

**Task 3c — CodeQL Static Analysis (Stage 3):**
```yaml
- uses: github/codeql-action/init@v3
  with:
    languages: python
- uses: github/codeql-action/analyze@v3
```

Stage 4 (Trivy container scan) is **provided complete** — no TODO required.

---

## Component C: Notebook Reference

The notebook uses two pre-collected scan reports rather than running live tools
(a full ZAP active scan requires 15–20 minutes against a running service).

**`zap_scan_report.json`** — 5 OWASP ZAP findings:
- 2 High-risk (missing auth, no rate limiting)
- 2 Medium-risk (server disclosure, debug tracebacks)
- 1 Low-risk (missing security headers)

**`dependabot_cve_report.json`** — 4 CVE findings:
- 1 Critical (fastapi 0.95.0 — path traversal)
- 2 High (pydantic 1.10.0 — ReDoS; numpy — glibc, but **false positive**)
- 1 Medium (uvicorn 0.20.0 — info disclosure)

The false positive is the most important analytical exercise: CVE-004 reports a
`numpy` vulnerability but the affected condition (glibc < 2.34) does not apply to
the `python:3.10-slim` Docker image (uses glibc 2.35). Students must document
a suppression justification rather than blindly upgrading.

---

## DevSecOps Pipeline Overview

```
Developer push
  ↓
Stage 1: Secret Scanning (truffleHog)   ← blocks if hardcoded keys found
  ↓
Stage 2: Dependency CVE Audit (pip-audit) ← blocks on CRITICAL/HIGH CVEs
  ↓
Stage 3: Static Analysis (CodeQL)       ← blocks on code-level vulnerabilities
  ↓
Stage 4: Container Scan (Trivy)         ← blocks on CRITICAL/HIGH image CVEs
  ↓
Stage 5: OWASP ZAP (stub)              ← dynamic scan (requires live service)
  ↓
Deploy to Kubernetes
```

This pipeline implements the "shift-left" principle: security checks run in the
repository before the code ever reaches a container or the cluster.

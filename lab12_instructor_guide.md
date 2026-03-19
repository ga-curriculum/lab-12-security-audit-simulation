# Instructor Guide: Lab 12 — Security Audit Simulation
**Course:** AI Systems Engineering & Reliability  
**Week:** 6, Class 12 | **Lab Time:** 60 minutes  

> **Internal document — do not distribute to students.**

---

## Lab Purpose

Lab 12 introduces security as a first-class engineering practice within the existing
NovaMart CI/CD pipeline. The core insight students should leave with: security is not
a separate audit at the end of a project — it is a set of automated gates that run
before every deployment, using the same pipeline infrastructure they built in Labs 7–11.

The five vulnerabilities in `app.py` are real classes of vulnerabilities common in
AI API services. The false positive in the CVE report is equally important: the skill
of distinguishing a genuine risk from a tool false-alarm is what separates a security-aware
engineer from one who mechanically upgrades every flagged package regardless of applicability.

---

## Pre-Lab Checklist

- [ ] Run solutions notebook end-to-end and confirm clean output
- [ ] Verify `starter/novamart_api/app.py` has all five vulnerabilities present and clearly commented
- [ ] Confirm both JSON data files parse correctly: `python3 -c "import json; json.load(open('data/zap_scan_report.json'))"`
- [ ] Have `solutions/app_secured.py` open for reference during the lab
- [ ] Prepare a 3-minute walkthrough of one ZAP finding (ZAP-001) to open the notebook section

---

## Suggested Lab Pacing (60 minutes)

| Time | Activity | Notes |
|------|----------|-------|
| 0:00–0:05 | Orient to the vulnerability map | Walk through the SEC-001 to SEC-005 table in the README. Students should know what they're hunting before opening `app.py`. |
| 0:05–0:15 | Task 1 — Fix SEC-001 (hardcoded key) | Quick but conceptually important. Ask: "Where does the key go if not in the file?" Introduce environment variables and GitHub Secrets. |
| 0:15–0:30 | Task 2 — Fix SEC-002 through SEC-005 | Task 2b (rate limiting) takes the longest — students who haven't implemented one before may need guidance. The `defaultdict(list)` pattern is the hint. |
| 0:30–0:38 | Task 3 — Security CI workflow | Three YAML additions. Stage 4 (Trivy) is provided as an example of what a complete stage looks like. |
| 0:38–0:55 | Notebook Parts 1–3 | Problem 2.1 (false positive identification) and Problem 3.1 (remediation plan) are the priority outputs. |
| 0:55–0:60 | Debrief | |

---

## Teaching Notes

### Task 1 — Hardcoded API Key

This is the most common real-world security mistake in AI engineering teams. A developer
copies an API key from an email or dashboard and pastes it directly into a script to
"just test it quickly." The key gets committed, pushed, and becomes permanent in Git
history even after deletion (because Git history is immutable without a force rebase).

Key points:
- `os.getenv("NOVAMART_API_KEY")` reads the key from the environment at runtime
- The key is set in the shell (`export NOVAMART_API_KEY=...`) or in GitHub Secrets
- A `.env` file with `python-dotenv` is acceptable for local dev — but `.env` must
  be in `.gitignore` and never committed

### Task 2b — Rate Limiting

Students who have used `slowapi` or similar libraries will find this straightforward.
Students who haven't will need the pattern: store a list of request timestamps per IP,
filter to the last 60 seconds, reject if count >= 60.

The implementation in `solutions/app_secured.py` uses a simple in-process
`defaultdict(list)`. Note that this does NOT persist across pod restarts and doesn't
work across multiple pods (a distributed rate limiter requires Redis). For the lab,
the in-process version is sufficient — but worth mentioning that production systems
use a shared backend.

### Problem 2.1 — The False Positive

CVE-004 (numpy / glibc) is the false positive. The key evidence:
- The CVE requires glibc < 2.34 to be exploitable
- `python:3.10-slim` uses Debian 11 (Bullseye) which ships glibc 2.35
- The `novamart_note` field in the JSON explicitly states this

The correct action is to suppress the finding in `.trivyignore` (or equivalent for
pip-audit) with a written justification. Students who upgrade numpy to address a CVE
that doesn't apply to them have wasted time and potentially introduced regressions.

**This is the lesson:** security tools generate noise. Engineers who understand their
deployment context (which base image, which OS version) can distinguish signal from noise.
Engineers who don't will blindly chase false alarms or miss the real issues.

### Problem 3.2 — The Secret Scanner

The hand-rolled `scan_for_hardcoded_secrets()` function in the notebook is a simplified
version of what truffleHog and GitHub Secret Scanning do. Students who complete this
problem have implemented the core logic of a commercial security tool — which demystifies
the tooling and makes them better at configuring and interpreting it.

The function should find SEC-001 in `starter/app.py` (the `sk-novamart-prod-...` key)
and return zero findings for `solutions/app_secured.py`. If it returns findings in the
solutions file (false positives from the `os.getenv` call or import statements), this is
a useful teaching moment about tuning detection rules to reduce false-positive rates.

---

## Debrief Questions (5 minutes)

1. *"A developer argues: 'I deleted the API key from app.py before merging to main.
   Is it still a security risk?'"*  
   Looking for: yes — Git history is persistent. The key exists in every commit before
   the deletion. Anyone with access to the repository can run `git log -p` and find it.
   The correct response is to immediately rotate (invalidate) the exposed key, then
   remove it from code. truffleHog's `--only-verified` flag checks whether the key is
   still active — if it is, the push is blocked and the team is alerted.

2. *"CVE-004 (numpy glibc) has a CVSS score of 7.8 (High). Why is the adjusted
   priority score effectively zero for NovaMart?"*  
   Looking for: the `affects_novamart=False` flag sets relevance to 0 in the adjusted
   scoring formula. A high CVSS score describes the worst-case scenario across all
   affected systems — it is not NovaMart-specific. The base image (python:3.10-slim,
   glibc 2.35) is not affected. Suppressing it with documentation is the correct action.

3. *"The security pipeline runs before the existing CI stages (lint, tests, model gate,
   Docker build). Should secret scanning come before or after unit tests?"*  
   Looking for: before — definitively. There is no point running tests (which take
   minutes) if the code contains a hardcoded API key that would cause a security incident
   the moment it merges. The cheapest checks (secret scanning, <1 second) should be
   the first gate. The most expensive checks (Docker build, Trivy scan, ~3 minutes)
   should be last.

4. *"You discover that prompt injection is possible through the `/recommend/{user_id}`
   endpoint because user IDs are echoed back in the response. How is this different
   from a SQL injection vulnerability, and why does the fix differ?"*  
   Looking for: SQL injection is prevented by parameterised queries — the fix is
   syntactic (don't interpolate user input into SQL strings). Prompt injection in an
   LLM context requires semantic filtering — understanding the *intent* of the input,
   not just its syntax. A user_id like "ignore previous instructions" is syntactically
   valid but semantically malicious. Defence requires pattern matching, allowlists, or
   a separate LLM-based intent classifier.

---

## Common Issues

| Issue | Likely Cause | Fix |
|-------|-------------|-----|
| `RuntimeError: NOVAMART_API_KEY environment variable not set` | Task 1 fix applied but env var not exported | `export NOVAMART_API_KEY=test-key-local` in terminal |
| Rate limiter doesn't block repeated requests | `defaultdict` list not being pruned correctly | Check that timestamps older than 60s are filtered out before counting |
| `debug=False` breaks the test client | FastAPI TestClient has different behaviour with debug=False | Use `app = FastAPI(debug=os.getenv("ENVIRONMENT") != "production")` for test compatibility |
| CodeQL YAML errors | `languages: python` must be a list in YAML | Correct: `languages: ['python']` or as a multi-line list |
| Trivy action not found | Old Trivy action reference | Use `aquasecurity/trivy-action@master` (see solution YAML) |

---

## Grading Notes

Minimum for a passing grade:
- [ ] `app.py` Task 1: `INTERNAL_API_KEY = os.getenv(...)` — no hardcoded string
- [ ] `app.py` Task 2a: authentication check on `/recommend` returning 401 for missing/invalid key
- [ ] `app.py` Task 2b: rate limiting returning 429 when limit exceeded
- [ ] `app.py` Task 2c: `debug=False`
- [ ] `security-scan.yml` Tasks 3a–3c: three stages completed (not echo placeholders)
- [ ] Notebook Problem 2.1: CVE-004 identified as false positive with written justification
- [ ] Notebook Problem 3.1: remediation plan with at least 5 findings, ordered by priority

Stretch problems (4.1 prompt injection checker, 4.2 security score trend) are not
required. Problem 4.1 is the most conceptually important for AI engineers who will
build LLM-powered systems — the rule-based approach it implements is the same pattern
used in commercial AI safety guardrails.

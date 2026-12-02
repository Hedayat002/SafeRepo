# SafeRepo Testing Architecture & Guide

## 1. Overview

SafeRepo maintains a comprehensive, automated test suite designed to verify functional correctness, system invariants, security boundaries, and architectural isolation.

The recovery branch records current test results in the [security recovery tracker](SECURITY_RECOVERY.md). Vitest enforces the 80% line coverage threshold for services and utilities.

---

## 2. Testing Stack & Environment

| Component | Technology | Purpose |
|-----------|------------|---------|
| Test Runner | [Vitest](https://vitest.dev/) | High-performance ESM test execution |
| Coverage Engine | `@vitest/coverage-v8` | Accurate line, statement, and branch coverage reporting |
| Test Database | Dedicated Docker MongoDB 7 | Full MongoDB database instance for realistic aggregation, indexing, and TTL behavior |
| Mocking | Vitest built-in (`vi.spyOn`, `vi.fn`, `vi.mock`) | Module and network isolation without third-party libraries |
| UI Rendering | `react-dom/server` | Fast server-side component rendering and HTML snapshot verification without heavy DOM emulators |

---

## 3. Test Categories & Organization

Test files reside in `__tests__` subdirectories adjacent to the modules they validate:

### 3.1 Scanner & Worker Tests (`src/lib/scanner/__tests__/`)
- **`queue.test.ts`:** FIFO queue claiming, atomic `findOneAndUpdate` leasing, stale scan sweeper, heartbeat updates, cancellation handling.
- **`retention.test.ts`:** TTL expiration cleanup, cascade deletion of findings, per-user scan cap enforcement, active scan protection.
- **`normalizer.test.ts`:** Cross-scanner deduplication, deterministic vulnerability fingerprinting, SARIF/OSV/Trivy normalization.
- **`semgrep.test.ts`:** SAST rule execution, output parsing, Stage 1 Docker runner isolation.
- **`trivy.test.ts`:** SCA dependency vulnerability scanning, lockfile parsing.
- **`osv.test.ts`:** OSV API batch vulnerability query client, retry logic, timeout handling.
- **`gitleaks.test.ts`:** Secret detection and automatic redaction of leaked credentials.
- **`workspace.test.ts`:** Workspace acquisition, symlink escape prevention, directory cleanup.
- **`orchestrator.test.ts`:** Multi-scanner sequential execution, global deadline enforcement, container abort handling.

### 3.2 API Route Integration Tests (`src/app/api/**/__tests__/`)
- **`scan-lifecycle.test.ts`:** `DELETE /api/v1/scans/:id` (cascade deletion, 409 in-progress rejection, 429 rate limit), `POST /api/v1/scans/:id/cancel` (queued/in-progress cancellation), and extended `GET /api/health`.
- **`security-hardening.test.ts`:** CSP headers, error sanitization, anti-enumeration boundaries (404 not 403), request ID tracing, header redaction.
- **`scans.test.ts`:** `POST /api/v1/scans` creation, input validation, repository size checks, pagination.
- **`findings.test.ts`:** Findings filtering (severity, scanner, category), pagination, and rate limiting.
- **`health.test.ts`:** Health check availability and status.

### 3.3 Security & Auth Tests (`src/lib/**/__tests__/`)
- **`session.test.ts`:** Opaque session creation, TTL expiration, logout, cookie attributes.
- **`rate-limit.test.ts`:** In-memory sliding window algorithm, window reset, header generation.
- **`github.test.ts`:** GitHub App token exchange, repository metadata fetching.

### 3.4 Dashboard UI Component Tests (`src/components/__tests__/`)
- **`dashboard-components.test.ts`:** Server-side component rendering tests for scan cards, findings tables, badge components, and filters using `react-dom/server`.

---

## 4. Test Execution

Use the standalone test stack from the repository root. Run lint, types, tests, audit, and build with the same Docker-based commands as [CI](../.github/workflows/ci.yml).

```bash
export COMPOSE_PROJECT_NAME=saferepo-test-$(tr -d - </proc/sys/kernel/random/uuid)
docker compose --env-file /dev/null -f docker-compose.test.yml build
docker compose --env-file /dev/null -f docker-compose.test.yml up -d --wait test-mongo
docker compose --env-file /dev/null -f docker-compose.test.yml run --rm --no-deps -T tests
docker compose --env-file /dev/null -f docker-compose.test.yml down
```

Use these commands in a Linux shell with a Docker client, or run the GitHub Actions workflow. The cleanup command targets the generated test project.

The test database uses temporary storage on an internal Compose network. It publishes no database ports and does not use the development stack. Run each test invocation under a fresh Compose project identity with its dedicated database user. The harness verifies the connected database and authenticated role before test cleanup.

## 5. Test Data

Use synthetic repositories, credentials and findings. Keep fixture integration tests separate from production smoke tests and private GitHub acquisition. Private acquisition requires a designated test repository and specifically authorized test credentials.

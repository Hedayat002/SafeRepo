# API_SPEC.md — SafeRepo (Proposed)

**Status:** Draft — Endpoint contracts are proposed, not finalized.

**Base:** `http://localhost:3000/api/v1` (local development)

Do not implement APIs until the relevant phase is approved.

---

## API Responsibilities

The SafeRepo API handles:

1. **Authentication** — GitHub OAuth flow, session management
2. **GitHub Integration** — List accessible repositories, fetch repository metadata
3. **Scan Management** — Create scans, track status, retrieve results
4. **Findings** — Query normalized security findings
5. **Health** — Application and database health checks

Cookie-authenticated changes to scans and logout require an `Origin` matching
an entry in `ALLOWED_ORIGINS`. API clients using session cookies must supply that
header. Missing or disallowed origins receive HTTP 403.

---

## Proposed API Areas

### Authentication

| Method | Path | Purpose | Phase |
|--------|------|---------|-------|
| GET | /api/v1/auth/github | Initiate GitHub OAuth flow | 01 |
| GET | /api/v1/auth/github/callback | GitHub OAuth callback | 01 |
| GET | /api/v1/auth/me | Get current authenticated user | 01 |
| POST | /api/v1/auth/logout | End session | 01 |

Sessions are opaque, server-side records bound to the authenticated user. GitHub credentials are kept server-side.

### GitHub Repositories

| Method | Path | Purpose | Phase |
|--------|------|---------|-------|
| GET | /api/v1/repos | List accessible GitHub repositories | 01 |
| GET | /api/v1/repos/:owner/:name | Get repository metadata | 01 |

> TBD — Pagination, filtering, and caching strategy for repository listing.

### Scans

| Method | Path | Purpose | Phase |
|--------|------|---------|-------|
| POST | /api/v1/scans | Request a new scan | 02 |
| GET | /api/v1/scans | List user's scan history (paginated) | 02 |
| GET | /api/v1/scans/:id | Get scan details, status, and scanner coverage warnings | 02 |
| DELETE | /api/v1/scans/:id | Delete a terminal scan and its findings | 08 |
| POST | /api/v1/scans/:id/cancel | Cancel a queued or active scan | 08 |
| GET | /api/v1/scans/:id/findings | Get findings for a scan (paginated, filterable) | 03+ |

Scan jobs are queued. Requests act on scans owned by the authenticated user.

### Findings

| Method | Path | Purpose | Phase |
|--------|------|---------|-------|
| GET | /api/v1/scans/:id/findings | Get normalized findings | 03+ |

Expected query parameters (proposed):
- `severity` — Filter by severity (critical, high, medium, low, info)
- `category` — Filter by category (sast, dependency, secret, configuration)
- `scanner` — Filter by scanner (semgrep, trivy, gitleaks, osv)
- `page`, `limit` — Pagination

> TBD — Findings export format, finding detail endpoint, finding suppression/dismissal.

### Health

| Method | Path | Purpose | Phase |
|--------|------|---------|-------|
| GET | /api/health | Application health check | 01 |

---

## Validation

All API inputs will be validated using Zod at the handler level.

- Invalid input → 400 with structured error
- No raw user input reaches the database unvalidated

---

## Error Format (Proposed)

```json
{
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "Human-readable description",
    "details": []
  }
}
```

Proposed error codes: `VALIDATION_ERROR`, `UNAUTHORIZED`, `FORBIDDEN`, `NOT_FOUND`, `CONFLICT`, `RATE_LIMITED`, `SCAN_FAILED`, `SCAN_TIMEOUT`

---

## Authentication

Authentication is via GitHub App (OAuth).

The application uses server-side sessions and HttpOnly cookies. OAuth callbacks validate the OAuth state. Cookie-authenticated scan mutations and logout require a permitted `Origin`.

---

## Rate Limiting

Scan creation will be rate-limited per user to prevent abuse.

> TBD — Rate limit values and implementation strategy.

Response headers (proposed):
- `X-RateLimit-Limit`
- `X-RateLimit-Remaining`
- `X-RateLimit-Reset`

---

## Pagination (Proposed)

```
?page=1&limit=20  (max limit: 100)
```

Response format:
```json
{
  "data": [],
  "meta": {
    "total": 0,
    "page": 1,
    "limit": 20,
    "pages": 0
  }
}
```

---

## Security

- Health and the OAuth initiation and callback routes are public
- Input validation with Zod on every handler
- Rate limiting on scan creation
- Exact origin allowlist for cookie-authenticated mutations (`ALLOWED_ORIGINS`)
- Security headers configured in Next.js and at ingress
- No secrets in response bodies
- No discovered secrets exposed via findings API (redacted at storage time)

---

## Open API Design Questions

> TBD — The following require architectural decisions:

- Findings export/download
- Webhook notifications for scan completion
- WebSocket for real-time scan status updates

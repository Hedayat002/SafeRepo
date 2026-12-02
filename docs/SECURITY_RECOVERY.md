# SafeRepo security recovery

**Current checkpoint, 2026-12-02.** PR #1 was accepted and merged. Phase 10 Step 1 is complete. Step 2 host provisioning awaits approval. See the [post-merge readiness report](BETA/POST_MERGE_READINESS.md).

Recovery started on 2 December 2026 from [`435528a`](https://github.com/Hedayat002/SafeRepo/commit/435528a1c09c0ee082547c201f3546a5a2391723). The product roadmap and the recovery stages track separate work. Phase 10 has a beta plan and still requires its host-provisioning and cohort approvals.

The Phase 09 entries in project memory describe an earlier checkout. Git records the Phase 09 deployment implementation (`f229b78`), its follow-up fixes (`4a74682`), and the Phase 10 planning documents (`cd94bf5`). Earlier verification is historical evidence. The referenced Workspace/AI-OS standards were unavailable in the mounted workspace.

## Findings on the recovery baseline

Severity estimates describe the effect if the relevant prerequisite is present. Runtime state and deployment configuration require separate evidence.

| ID | Severity | Source evidence and prerequisite | Workstream |
|---|---|---|---|
| SEC-01 | Critical | Historical test hooks issue broad collection deletes. The recovery harness restricts the address, but grants the test process MongoDB administrator credentials. CI still provisions a host-published MongoDB and calls npm on the runner. | Test isolation |
| BUG-01 | High | The authenticated scan request verifies repository access, but the worker does not have an OAuth credential. Private checkout requires a live authorization grant for the requested repository. | Credentials |
| BUG-02 | High | The worker joins internal networks only. GitHub and OSV access needs an outbound path; the production topology must be verified independently. | Scanner isolation |
| BUG-03 | High | The worker passes worker-local source paths as Docker bind mount sources. The daemon resolves them in its own filesystem. | Scanner isolation |
| BUG-04 | High | Semgrep rule lookup depends on a worker-local bind mount interpreted by the daemon. | Scanner isolation |
| SEC-02 | High | Session documents store the GitHub token as plaintext. Database readers and backups can recover it. Git clone authentication also needs a delivery mechanism that excludes process arguments and persistent configuration. | Credentials |
| SEC-03 | Medium | Application rate limits consume forwarded client IP data. Caddy's default handling reduces exposure on its normal route. Requests directly reaching the service have a different trust boundary. | Request security |
| SEC-04 | Medium | Cookie-authenticated mutations require an explicit browser origin policy. SameSite cookies alone do not distinguish origins within a site. OAuth callback state is a separate check. | Request security |
| SEC-05 | High | The beta Docker proxy mediates methods and paths while the trusted worker can submit container creation payloads. The accepted GA architecture requires a dedicated worker host and daemon. | Scanner isolation and infrastructure review |
| BUG-05 | Semantics confirmed | Phase 08 defines a periodic total scan count cap which prunes terminal records only. Active scans can keep the total above the cap. The implementation and baseline tests agree. | Scanner correctness |
| SCAN-01 | High | Scanner exit, skip and parse behavior can affect whether the dashboard accurately describes incomplete coverage. Trivy also depends on an offline vulnerability database. | Scanner correctness and isolation |
| FR-10 | Documentation | Phase 06 and Phase 08 defer npm audit and pip-audit for repositories. Active documentation still includes both in implemented scanner lists. | Scanner correctness and documentation |
| DEP-01 | Verification required | The earlier main-branch environment audit flagged production dependencies. Rerun against the final recovery lockfile inside Docker, and record actual advisory and compatibility results. | Release verification |
| DB-01 | High | Baseline web and worker connect to the embedded Mongo service without credentials. Access to the backend network grants database authority in that configuration. | Release isolation |
| ING-01 | High | Baseline Caddy starts with an HTTP listener. Publishing port 443 alone has no effect on TLS or delivery of Secure session cookies. | Request security |
| BUILD-01 | Medium | Production stages copied only the root `node_modules`, omitting workspace-local installed packages in npm's split dependency layout. | Release packaging |
| DATA-01 | High | A worker crash during clone could leave acquired files on the shared volume because the lease began before the workspace path was recorded. | Scanner isolation |

## Recovery changes and verification

| ID | Implemented on the recovery branch | Verification and remaining work |
|---|---|---|
| SEC-01 | Run-scoped Compose database, internal network, tmpfs, database-scoped role, identity-checked cleanup and Docker-only CI. Removed the native MongoDB fallback and dependency. | Disposable MongoDB reached authenticated readiness. An early Docker run completed 537 tests with 534 passing and three failures. The corrected full suite and coverage gate passed in GitHub Actions after the cloud Docker daemon ran out of storage. |
| BUG-01, SEC-02 | AES-256-GCM session encryption with a separate versioned keyring, exact user and session binding, expiry checks, and a Git credential helper scoped to the requested HTTPS repository. | Public acquisition passed inside Docker. Regression tests cover synthetic credential handling. Live private acquisition needs an authorized fixture. Legacy plaintext sessions require sign-in again. Existing session data stays subject to its current retention policy. |
| BUG-02 | Separate worker HTTPS egress proxy for GitHub and OSV. Stage 1 scanners retain disabled networking. | Production Compose templates passed static validation. The packaged proxy accepted its configuration, reached GitHub and OSV from a test client on an internal network, and denied an unlisted hostname. |
| BUG-03, BUG-04, DATA-01 | Read-only workspace volume subpaths, image-packaged Semgrep rules, lease-scoped workspace registration before clone, and targeted cleanup. | Semgrep processed a harmless source fixture using the packaged rules and a read-only subpath. Final regression and worker crash coverage remain merge gates. |
| SEC-03, SEC-04, ING-01 | Authenticated Caddy client metadata, per-user request buckets and exact browser Origin enforcement on cookie-authenticated mutations. | Caddy accepted the HTTPS configuration in Docker. Browser OAuth against a real test GitHub App and live ingress remain pending. The limiter is process-local. |
| SEC-05 | Existing beta proxy scope and limitations documented. Scanner containers keep their hardened resource and network settings. | GA requires a dedicated worker host and daemon. Payload-level admission still needs design and infrastructure review. |
| BUG-05 | Preserved terminal pruning and the periodic soft total-storage cap. | Tests cover active scan preservation. The cap does not reject admission. |
| SCAN-01, FR-10 | Validated scanner outputs, surfaced incomplete coverage, preserved API statuses, sorted findings by severity before pagination, and corrected the advertised scanner list. Trivy now stages a disk-backed snapshot limited to 2 GiB. | Gitleaks and Semgrep passed synthetic smoke checks. An official Trivy DB measured 1,874,255,872 bytes and exceeded the original tmpfs. Trivy produced a valid filesystem report using the final disk-backed layout with container networking disabled. |
| DEP-01, BUILD-01 | Updated Next.js, Mongoose, Zod, Sharp and source-map-js after the Docker audit reported five affected entries. Preserved installed workspace dependencies in production image stages. | Production dependency audit, application build, and image packaging passed in GitHub Actions. Mongoose and Zod manifest ranges previously disagreed with the major versions installed by the old lockfile. |
| DB-01 | Opt-in authenticated embedded MongoDB with a dedicated volume and application role. | The bootstrap created and authenticated the database-scoped synthetic application user in a disposable Docker instance. Existing data requires a separately reviewed migration. |

The Alpine package mirror was denied by the cloud egress policy. The [first GitHub Actions run](https://github.com/Hedayat002/SafeRepo/actions/runs/46895070035) passed Docker lint, type checking, the complete coverage suite, the production dependency audit, the application build, and packaging for the web, worker, and egress images. The [follow-up run](https://github.com/Hedayat002/SafeRepo/actions/runs/46895917056) passed the worker proxy and offline Trivy smoke checks. The hosted runners used disposable infrastructure and synthetic configuration.

## Embedded MongoDB compatibility

The embedded database is opt-in via the `embedded-mongo` Compose profile. Its image initializes a dedicated application user with the `readWrite` role scoped to the `saferepo` database. Supply separate administrator and application credentials through Docker configuration. The required application `MONGODB_URI` must use the latter account with `authSource=saferepo`. The profile uses a new `mongo_authenticated_data` volume. Existing volumes and databases require a separate reviewed migration. Keep the worker on private database connectivity when selecting an external MongoDB deployment.

## Merge and beta gates

The cancellation regression exercises the real worker heartbeat against disposable MongoDB. It checks that the worker receives the abort signal before scanner teardown and workspace cleanup. Full worker-topology validation remains a beta gate.

- Require passing Docker CI and review the branch's dependency and configuration changes before merging.
- Exercise worker lease loss, cancellation and workspace cleanup with deployed service topology in a disposable staging stack.
- Validate authenticated private acquisition with separately authorized test credentials and a designated test repository.
- Review ingress and outbound policy, deployment configuration compatibility, and the residual Docker API authority before any beta rollout.
- Phase 10 cohort execution and GA readiness require their own acceptance evidence and approvals.

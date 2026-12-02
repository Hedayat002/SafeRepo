# Phase 10 Step 2 readiness

## Accepted baseline

PR #1 was reviewed and merged at `4d39aac7f33e122239ebc52dbda394bf68d1846a`. Its parents are the previous main commit `8b1c106` and recovery head `a49403f`. The merged file tree matches the recovery head exactly. [PR #1 and acceptance record](https://github.com/Hedayat002/SafeRepo/pull/1)

The independent push workflow for that exact main commit passed all three jobs. It validated the Compose profiles, built the disposable test stack, passed lint, type checking, regression and coverage, passed the production audit and app build, built the web, worker, and egress images, and passed worker egress and offline Trivy checks. Recovery PR counts in the acceptance comment are historical. [Merged-main CI](https://github.com/Hedayat002/SafeRepo/actions/runs/46904357330)

## Readiness checklist

- [ ] Obtain approval for host provisioning. Confirm capacity with disposable load evidence. Use a patched Linux host, plan an initial 4 vCPUs, 8 GiB RAM and 80 GiB SSD as sizing assumptions, then adjust to measured scanner concurrency and database growth.
- [ ] Verify Docker Engine support for read-only volume subpaths and Docker Compose 2.33.1 or later for gateway priority. Use Docker Engine 28 or later as the initial verified compatibility target.
- [ ] Reserve space for the pinned scanner images, the approved offline Trivy database, and up to 2 GiB of scratch space per concurrent Trivy scan. Allow for repository workspaces, MongoDB growth, image upgrades, logs, and backups. Validate free space and freshness before enabling the worker.
- [ ] Build the repository-defined Semgrep rules image. Preload the pinned Trivy and Gitleaks images. Provision the Trivy DB through a trusted maintenance container. Recheck freshness and permissions after refresh.
- [ ] Restrict ingress to Caddy on HTTPS and HTTP redirection. Restrict administrative SSH by source. Keep MongoDB and Docker proxy ports private. Verify worker GitHub and OSV egress and isolation of offline scanner containers.
- [ ] Use unique Compose project identities, isolated networks, synthetic GitHub values, and disposable database storage for staging. Adopt separate securely provisioned keys for the GitHub OAuth app, session secret, token encryption keyring and active key ID, ingress token, and database credentials on an approved beta host.
- [ ] Choose a fresh authenticated embedded MongoDB volume or a separately reviewed private route to managed MongoDB. Give application identities database-scoped roles. Review an authorized migration and recovery plan for any existing data.
- [ ] Validate independent backups and restore into a disposable environment. Retain the validated prior release and compatible environment configuration for rollback. Restoring live data requires explicit approval.
- [ ] Monitor HTTP health, queue depth and age, worker heartbeats, crash recovery, scanner failures, DB and workspace disk capacity, Trivy database freshness, and access logs with credential redaction.
- [ ] Review the worker isolation boundary. The beta socket proxy filters paths and methods. GA requires a dedicated Docker worker host and daemon and reviewed payload admission.
- [ ] Halt beta on credential disclosure, cross-tenant data access, unauthorized Docker or filesystem access, data loss, or uncontrolled resource exhaustion. Resume after remediation, verification and approval.
- [ ] Accept the isolated staging evidence and private-repository fixture results, sign off the launch decision and rollback owner, and separately approve Cohort 1.

Phase 10 Step 1 is complete. Disposable cloud validation provides engineering evidence for Step 2. Host provisioning, production migration and cohort rollout remain approval gates.

## Post-merge findings

| Finding | Evidence and disposition | Verification |
|---|---|---|
| Worker shutdown and stale cleanup | The worker logged that it aborted timed-out jobs without delivering a signal. The Compose grace period also expired before the worker could drain. The branch tracks active controllers, bounds the cleanup drain, launches Node directly, and gives the container enough time to stop. Reconciliation uses the atomically finalized workspace and scopes deletion to its tenant. | Focused worker regression and disposable lifecycle checks. |
| Logout after key retirement | Logout previously required GitHub token decryption. The endpoint now enforces Origin and revokes the opaque session without needing the retired key. | Retired-key logout regression. |
| Mixed OSV coverage | A single resolved dependency previously hid incomplete coverage from other recognized manifests. The detector preserves valid coordinates and reports unsupported or unreadable inputs. | Case with a supported lockfile alongside unsupported and malformed manifests. |
| Operational script drift | Scanner preload pulled upstream Semgrep without the packaged rules. The legacy preflight relied on line matching and implicit Compose environment loading. The branch validates a synthetic resolved model in an isolated container and preloads the packaged scanner image. | Disposable Docker validator accepted the embedded model and rejected missing services. Smoke tooling rejected a credential-bearing synthetic URL before networking. |
| Docker API and credentials | The socket proxy mediates methods and paths. The trusted Git child briefly holds the repository-scoped credential in its process environment. | Beta infrastructure review and dedicated worker isolation remain required. Live private acquisition is pending the [authorized fixture procedure](PRIVATE_REPOSITORY_VALIDATION.md). |

The cloud daemon had 1.8 GiB free at the start of this task. Full disposable topology validation uses GitHub-hosted Linux Docker. Operational script probes used small network-disabled local containers. Existing development and production databases and volumes were outside the test scope.

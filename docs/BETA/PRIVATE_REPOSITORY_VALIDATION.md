# Private repository acceptance

Live private GitHub acquisition is pending separate authorization. Docker regression fixtures cover encrypted sessions, key rotation, expiry, logout, tenant and session binding, and repository-scoped invocation of the Git credential helper.

## Prerequisites

Use an approved disposable Linux Docker staging stack with authenticated, disposable MongoDB and an approved HTTPS callback. The designated GitHub App must have a staging callback URL and read-only access limited to a designated private fixture repository. Use two test users or browser profiles and a second fixture repository outside the installation's scope. Populate client credentials, the active key ID, the token encryption keyring, and the ingress token through the staging secret store. Record test IDs and outcomes only. Keep secret values, browser cookies, and OAuth callback query strings out of logs, captures, and CI artifacts.

Use harmless source and inert dependency manifests in the fixture. Confirm the scanner sees only the isolated workspace. Stop and release only resources labeled for the test run.

## Acceptance cases

| Case | Operation | Expected evidence |
|---|---|---|
| Authorized clone | Sign in with the authorized fixture account, select the fixture repository and enqueue a scan. | Correct repository and branch, scan owned by the submitting account, expected findings or explicit incomplete coverage, and a cleaned workspace. |
| Exact session | Sign into the same account in two browser profiles. Queue a scan from the first profile while the disposable worker is stopped. Log out that profile before starting the worker. | The queued job fails with an authorization error while the other profile can still start a new job. |
| Session expiry | Repeat with a short test session lifetime. Resume the worker after the submitting session expires. | The claimed job fails before clone. Re-authentication creates a fresh session for a newly submitted job. |
| Revoked GitHub credential | Revoke access for the dedicated test app or account after queueing and before the worker claims the job. | The job ends with a sanitized authorization or clone failure. No partial checkout remains. |
| Unauthorized access | Attempt the out-of-scope fixture repository with an authenticated test user. Check that another user cannot view or mutate the submitting user's scan. | The scan request is rejected, and cross-user operations return no scan or findings. |
| Rotation and logout | Add a replacement key, activate it on web and worker, and verify that sessions encrypted under both keys still work. Retire the old key after the intended overlap and log out a browser with an old session. | The retired-key session cannot authenticate. Logout removes its database record and clears its cookie. |
| Credential scope and redaction | Compare the tested container settings and reviewed code to the helper's synthetic regression cases. Inspect sanitized logs, argument lists, Git configuration shape, and scanner environment variable names. | Token-free URL, command line and Git config, no scanner token environment variable, and no authorization headers or tokens in logs. The short-lived Git process environment is a trusted worker boundary. Avoid collecting its environment. |

Record the branch, image references, fixture aliases, test cases, failure stage, and cleanup confirmation. Live results apply to test credentials and that fixture. Production migration, deployment, and beta cohorts have separate approval gates.

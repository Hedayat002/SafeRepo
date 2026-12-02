import { env } from '@/lib/env';
import { logger } from '@/lib/logger';
import { Scan } from '@/models/scan';
import { Finding } from '@/models/finding';
import { acquireRepository } from './acquisition';
import { executeSemgrepScan } from './semgrep';
import { detectEcosystems } from './ecosystem';
import { executeTrivyScan, type TrivyVulnerabilityFinding } from './trivy';
import { executeOsvScan, type OsvVulnerabilityFinding } from './osv';
import { executeGitleaksScan } from './gitleaks';
import { normalizeDependencyFindings, type NormalizedFindingInput } from './normalizer';
import { ScannerTimeoutError } from './runner';
import { cleanupWorkspace } from './workspace';
import { checkAndHandleScanCancellation, transitionScanStatus, WorkerShutdownError } from './queue';
import type {
  FindingScanner,
  ScanSummary,
  ScannerErrorRecord,
  OrchestratorResult,
} from '@/types';

const EMPTY_SUMMARY: ScanSummary = { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 };
const ACTIVE_STATUSES = ['cloning', 'scanning', 'normalizing'] as const;

class ScanLeaseLostError extends Error {}

/**
 * Runs scanner stages for an owned job and publishes results only while its lease is valid.
 */
export async function executeOrchestratedScan(
  scanId: string,
  workerId: string = 'in-process-worker',
  accessToken: string | (() => Promise<string>) = '',
  workerSignal?: AbortSignal
): Promise<OrchestratorResult> {
  const startTime = Date.now();
  const scanTimeoutMs = env.SCAN_TIMEOUT_SECONDS * 1000;
  const deadline = startTime + scanTimeoutMs;
  const timeoutSignal = AbortSignal.timeout(scanTimeoutMs);
  const signal = workerSignal ? AbortSignal.any([timeoutSignal, workerSignal]) : timeoutSignal;
  const scanners: FindingScanner[] = [];
  const scannerErrors: ScannerErrorRecord[] = [];
  const warnings: string[] = [];
  let workspacePath: string | null = null;
  let ownedJob = false;
  let wroteFindings = false;
  let finalizedFailure = false;
  let stageError = 'Scan could not be started';

  function failed(error: string, status: 'failed' | 'timed_out' = 'failed'): OrchestratorResult {
    return {
      status,
      error,
      scanners: [],
      findingsCount: 0,
      summary: { ...EMPTY_SUMMARY },
      warnings,
      scannerErrors,
      durationMs: Date.now() - startTime,
    };
  }

  function checkRunning(): void {
    if (workerSignal?.aborted) throw new ScanLeaseLostError();
    if (timeoutSignal.aborted || Date.now() >= deadline) {
      throw new ScannerTimeoutError('Scan timed out');
    }
  }

  function timeoutFor(maxTimeoutMs: number): number {
    checkRunning();
    return Math.min(maxTimeoutMs, Math.max(1, deadline - Date.now()));
  }

  function recordWarning(
    scanner: FindingScanner,
    status: ScannerErrorRecord['status'],
    message: string
  ): void {
    scannerErrors.push(status === 'unavailable'
      ? { scanner, status, reason: message }
      : { scanner, status, error: message });
    warnings.push(`Warning: ${message}`);
    logger.warn({ scanId, scanner, status }, message);
  }

  async function runScanner(
    scanner: FindingScanner,
    failureMessage: string,
    execute: () => Promise<boolean>
  ): Promise<void> {
    checkRunning();
    try {
      const success = await execute();
      checkRunning();
      if (success) scanners.push(scanner);
    } catch (err) {
      checkRunning();
      if (err instanceof ScannerTimeoutError) throw err;
      recordWarning(scanner, 'failed', failureMessage);
    }
  }

  async function advance(
    current: 'cloning' | 'scanning',
    next: 'scanning' | 'normalizing',
    fields: Record<string, unknown> = {}
  ): Promise<void> {
    checkRunning();
    if (!await transitionScanStatus(scanId, workerId, current, next, fields)) {
      throw new ScanLeaseLostError();
    }
  }

  try {
    let scan = await Scan.findById(scanId);
    if (!scan) return failed('Scan not found');
    if (scan.status === 'queued') {
      const now = new Date();
      scan = await Scan.findOneAndUpdate(
        { _id: scanId, status: 'queued', cancelRequested: { $ne: true } },
        { $set: { status: 'cloning', workerId, startedAt: now, heartbeatAt: now } },
        { returnDocument: 'after' }
      );
    }
    if (!scan || scan.status !== 'cloning' || scan.workerId !== workerId || scan.cancelRequested) {
      return failed('Worker does not own an active scan');
    }
    ownedJob = true;
    checkRunning();

    stageError = 'Git clone failed or repository authorization is unavailable';
    const token = typeof accessToken === 'string' ? accessToken : await accessToken();
    checkRunning();
    const acquired = await acquireRepository({
      scanId,
      repositoryOwner: scan.repositoryOwner,
      repositoryName: scan.repositoryName,
      branch: scan.branch,
      accessToken: token,
      signal,
      onWorkspaceAllocated: async (allocatedPath) => {
        workspacePath = allocatedPath;
        checkRunning();
        if (!await transitionScanStatus(scanId, workerId, 'cloning', 'cloning', { workspacePath })) {
          throw new ScanLeaseLostError();
        }
      },
    });
    workspacePath = acquired.workspacePath;
    await advance('cloning', 'scanning', { commitSha: acquired.commitSha, workspacePath });

    stageError = 'Dependency manifest detection failed';
    const ecosystem = await detectEcosystems(workspacePath);
    let semgrepFindings: NormalizedFindingInput[] = [];
    let trivyFindings: TrivyVulnerabilityFinding[] = [];
    let osvFindings: OsvVulnerabilityFinding[] = [];
    let gitleaksFindings: NormalizedFindingInput[] = [];
    const scannerOptions = { scanId, userId: scan.userId.toString(), workspacePath, signal };

    await runScanner('semgrep', 'Semgrep scan failed', async () => {
      const result = await executeSemgrepScan({
        ...scannerOptions,
        timeoutMs: timeoutFor(env.SEMGREP_TIMEOUT_MS),
      });
      semgrepFindings = result.normalization.findings;
      return true;
    });

    await runScanner('trivy', 'Trivy scan failed', async () => {
      const result = await executeTrivyScan({
        ...scannerOptions,
        timeoutMs: timeoutFor(env.TRIVY_TIMEOUT_MS),
      });
      if (result.status === 'success') {
        trivyFindings = result.findings;
        return true;
      }
      if (result.status === 'unavailable') {
        recordWarning('trivy', 'unavailable', 'Trivy unavailable (offline vulnerability database missing or unusable)');
      } else {
        recordWarning('trivy', 'failed', 'Trivy scan failed');
      }
      return false;
    });

    if (ecosystem.coordinates.length > 0) {
      await runScanner('osv', 'OSV query failed', async () => {
        const result = await executeOsvScan({
          scanId,
          userId: scannerOptions.userId,
          coordinates: ecosystem.coordinates,
          timeoutMs: timeoutFor(env.OSV_TIMEOUT_MS),
          signal,
        });
        if (result.status === 'success') {
          osvFindings = result.findings;
          if (ecosystem.osvCoverageGaps?.length) {
            warnings.push('Warning: OSV coverage incomplete (one or more manifests did not provide supported exact versions)');
          }
          return true;
        }
        recordWarning('osv', result.status, result.status === 'unavailable'
          ? 'OSV unavailable (no supported exact dependency versions)'
          : 'OSV query failed');
        return false;
      });
    } else if (ecosystem.hasNode || ecosystem.hasPython) {
      recordWarning('osv', 'unavailable', 'OSV skipped (no supported exact dependency versions)');
    }

    await runScanner('gitleaks', 'Gitleaks scan failed', async () => {
      const result = await executeGitleaksScan({
        ...scannerOptions,
        timeoutMs: timeoutFor(env.GITLEAKS_TIMEOUT_MS),
      });
      if (result.status === 'success') {
        gitleaksFindings = result.findings;
        return true;
      }
      recordWarning('gitleaks', 'failed', 'Gitleaks scan failed');
      return false;
    });

    stageError = 'Finding normalization failed';
    await advance('scanning', 'normalizing');
    const dependencies = normalizeDependencyFindings(scanId, scannerOptions.userId, {
      trivyFindings,
      osvFindings,
    }).findings;
    const allFindings = [...semgrepFindings, ...dependencies, ...gitleaksFindings];
    const summary = { ...EMPTY_SUMMARY, total: allFindings.length };
    for (const finding of allFindings) summary[finding.severity]++;

    stageError = 'Finding persistence failed';
    const batchSize = 500;
    for (let i = 0; i < allFindings.length; i += batchSize) {
      checkRunning();
      const lease = await Scan.exists({
        _id: scanId, status: 'normalizing', workerId, cancelRequested: { $ne: true },
      });
      if (!lease) throw new ScanLeaseLostError();
      checkRunning();

      wroteFindings = true;
      const batch = allFindings.slice(i, i + batchSize);
      try {
        await Finding.insertMany(batch, { ordered: false, throwOnValidationError: true });
      } catch (err) {
        const bulkError = err as {
          writeErrors?: Array<{ code: number }>;
          mongoose?: { validationErrors?: unknown[] };
        };
        const writeErrors = bulkError.writeErrors ?? [];
        if (!writeErrors.length || !writeErrors.every(({ code }) => code === 11000)
          || bulkError.mongoose?.validationErrors?.length) throw err;
      }
    }

    checkRunning();
    const status = scanners.length > 0 ? 'completed' : 'failed';
    const error = status === 'failed'
      ? ['Scan failed: All scanners failed', ...warnings].join('; ')
      : warnings.length > 0 ? warnings.join('; ') : null;
    const durationMs = Date.now() - startTime;

    stageError = 'Scan finalization failed';
    const finalized = await transitionScanStatus(scanId, workerId, 'normalizing', status, {
      scanners,
      summary,
      error,
      completedAt: new Date(),
      duration: durationMs,
      metadata: { scannerErrors },
    });
    if (!finalized) throw new ScanLeaseLostError();

    return { status, scanners, findingsCount: summary.total, summary, warnings,
      scannerErrors, error: error ?? undefined, durationMs };
  } catch (err) {
    const shutdown = workerSignal?.reason instanceof WorkerShutdownError;
    const leaseLost = !shutdown && (err instanceof ScanLeaseLostError || workerSignal?.aborted);
    const timedOut = !leaseLost && !shutdown && (err instanceof ScannerTimeoutError || timeoutSignal.aborted);
    const error = shutdown ? 'Scan worker shut down before completion'
      : leaseLost ? 'Worker lease lost or scan cancelled'
        : timedOut ? 'Scan timed out before completion' : stageError;
    const result = failed(error, timedOut ? 'timed_out' : 'failed');

    if (ownedJob && leaseLost) {
      await checkAndHandleScanCancellation(scanId, workerId);
    } else if (ownedJob) {
      const finalized = await Scan.findOneAndUpdate(
        { _id: scanId, workerId, cancelRequested: { $ne: true }, status: { $in: ACTIVE_STATUSES } },
        { $set: {
          status: result.status,
          scanners: [],
          summary: { ...EMPTY_SUMMARY },
          error,
          completedAt: new Date(),
          duration: result.durationMs,
        } },
        { returnDocument: 'after' }
      );
      if (!finalized) {
        await checkAndHandleScanCancellation(scanId, workerId);
        return failed('Worker lease lost or scan cancelled');
      }
      finalizedFailure = true;
    }
    logger.warn({ scanId, stageError, status: result.status, leaseLost }, 'Scan execution ended early');
    return result;
  } finally {
    // Remove partial results for a failed attempt, including failures before the
    // first insert. Recheck terminal status and ownership before deletion.
    if (wroteFindings || finalizedFailure) {
      try {
        const unsuccessful = await Scan.findOne({
          _id: scanId, workerId, status: { $in: ['failed', 'timed_out'] },
        }).select('userId').lean();
        if (unsuccessful) await Finding.deleteMany({ scanId, userId: unsuccessful.userId });
      } catch {
        logger.warn({ scanId }, 'Could not remove partial scan findings');
      }
    }
    if (workspacePath) {
      try {
        await cleanupWorkspace(workspacePath);
        await Scan.findOneAndUpdate(
          { _id: scanId, workerId },
          { $set: { workspacePath: null } }
        );
      } catch {
        logger.warn({ scanId }, 'Failed to clean scan workspace');
      }
    }
  }
}

import os from 'os';
import crypto from 'crypto';
import { env } from '@/lib/env';
import { logger } from '@/lib/logger';
import { Scan, type IScan } from '@/models/scan';
import { Finding } from '@/models/finding';
import { cleanupWorkspace } from './workspace';
import { killDockerContainer } from './runner';
import { cleanupExpiredScans } from './retention';
import type { ScanQueueConfig } from '@/types';

/**
 * Phase 06 — In-Database Scan Queue, Worker & Reconciliation
 *
 * Implements:
 * - MongoDB-backed FIFO scan queue with atomic claiming
 * - Bounded concurrency control (MAX_CONCURRENT_SCANS)
 * - Periodic heartbeat monitoring
 * - Startup and periodic stale-scan reconciliation sweeper
 * - Graceful shutdown with drain semantics
 *
 * Delivery Semantics:
 * - Atomic single-owner claim: YES (findOneAndUpdate)
 * - Exactly-once execution: NOT guaranteed
 * - Idempotent persistence: YES (fingerprint unique index)
 *
 * Recovery Semantics:
 * - Stale scans are finalized as 'failed' (not re-queued)
 * - Prevents poison job retry loops
 */

// ─── Scanner names for deterministic container naming ───
const DOCKER_SCANNERS = ['semgrep', 'trivy', 'gitleaks'] as const;
const SHUTDOWN_CLEANUP_MS = 5_000;

export class WorkerShutdownError extends Error {
  constructor() {
    super('Scan worker shut down before completion');
  }
}

// ─── Worker Configuration ───

function getQueueConfig(): ScanQueueConfig {
  return {
    maxConcurrentScans: env.MAX_CONCURRENT_SCANS,
    pollIntervalMs: env.SCAN_QUEUE_POLL_INTERVAL_MS,
    staleTimeoutMs: env.SCAN_STALE_TIMEOUT_MS,
    scanTimeoutSeconds: env.SCAN_TIMEOUT_SECONDS,
    heartbeatIntervalMs: 15_000, // 15s heartbeat interval
  };
}

function generateWorkerId(): string {
  const hostname = os.hostname();
  const pid = process.pid;
  const ts = Date.now();
  const uuid = crypto.randomUUID();
  return `worker-${hostname}-${pid}-${ts}-${uuid}`;
}

// ─── Queue Operations ───

export interface EnqueueScanJobInput {
  userId: string | import('mongoose').Types.ObjectId;
  credentialSessionId?: string;
  repositoryOwner: string;
  repositoryName: string;
  repositoryUrl: string;
  branch: string;
}

/**
 * Enqueues a new scan job in MongoDB with status: 'queued'.
 * Atomic durable write per Phase 06 queue specifications.
 */
export async function enqueueScanJob(input: EnqueueScanJobInput): Promise<IScan> {
  const scan = await Scan.create({
    userId: input.userId,
    credentialSessionId: input.credentialSessionId,
    repositoryOwner: input.repositoryOwner,
    repositoryName: input.repositoryName,
    repositoryUrl: input.repositoryUrl,
    branch: input.branch,
    status: 'queued',
    summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 },
  });
  return scan;
}

/**
 * Atomically claims the next queued scan job using FIFO ordering.
 * MongoDB document-level locking ensures single-owner claiming.
 * Competing workers receive null.
 */
export async function claimNextScanJob(workerId: string): Promise<IScan | null> {
  const now = new Date();
  const scan = await Scan.findOneAndUpdate(
    { status: 'queued' },
    {
      $set: {
        status: 'cloning',
        workerId,
        startedAt: now,
        heartbeatAt: now,
      },
    },
    { sort: { createdAt: 1 }, returnDocument: 'after' }
  ).select('+credentialSessionId');
  return scan as unknown as IScan | null;
}

/**
 * Updates heartbeat timestamp for a leased scan.
 * Uses conditional ownership check to detect lease loss.
 * Returns true if heartbeat was updated, false if lease was lost.
 */
export async function updateScanHeartbeat(
  scanId: string,
  workerId: string
): Promise<boolean> {
  const result = await Scan.findOneAndUpdate(
    {
      _id: scanId,
      workerId,
      status: { $in: ['cloning', 'scanning', 'normalizing'] },
    },
    { $set: { heartbeatAt: new Date() } },
    { returnDocument: 'after' }
  );
  return result !== null;
}

/**
 * Checks if cancellation was requested for an active scan and finalizes it.
 * Transitions scan to 'failed' with error 'Scan cancelled by user', and cleans up
 * workspace, containers, and partial findings.
 * Returns true if the scan was cancelled, false otherwise.
 */
export async function checkAndHandleScanCancellation(
  scanId: string,
  workerId: string,
  abortController?: AbortController
): Promise<boolean> {
  const scan = await Scan.findOneAndUpdate(
    {
      _id: scanId,
      workerId,
      status: { $in: ['cloning', 'scanning', 'normalizing'] },
      cancelRequested: true,
    },
    {
      $set: {
        status: 'failed',
        error: 'Scan cancelled by user',
        completedAt: new Date(),
      },
    },
    { returnDocument: 'after' }
  );

  if (!scan) return false;

  abortController?.abort();
  logger.info({ scanId, workerId }, 'Active scan cancelled by worker');

  // Stop scanner containers before removing their inputs.
  for (const scanner of DOCKER_SCANNERS) {
    const containerName = `saferepo-scan-${scanId}-${scanner}`;
    try {
      await killDockerContainer(containerName);
    } catch (err) {
      logger.warn({ scanId, containerName, err }, 'Failed to kill container on cancellation');
    }
  }

  try {
    await Finding.deleteMany({ scanId: scan._id, userId: scan.userId });
  } catch (err) {
    logger.warn({ scanId, err }, 'Failed to purge partial findings on cancellation');
  }

  // Cleanup workspace
  if (scan.workspacePath) {
    try {
      await cleanupWorkspace(scan.workspacePath);
    } catch (err) {
      logger.warn({ scanId, err }, 'Failed to clean workspace on cancellation');
    }
  }

  return true;
}

/**
 * Transitions scan status with lease ownership verification.
 * Returns null if the transition was rejected (lease lost or invalid state).
 */
export async function transitionScanStatus(
  scanId: string,
  workerId: string,
  fromStatus: string,
  toStatus: string,
  metadata: Record<string, unknown> = {}
): Promise<IScan | null> {
  const update: Record<string, unknown> = {
    status: toStatus,
    heartbeatAt: new Date(),
    ...metadata,
  };

  const scan = await Scan.findOneAndUpdate(
    {
      _id: scanId,
      workerId,
      status: fromStatus,
      cancelRequested: { $ne: true },
    } as Record<string, unknown>,
    { $set: update },
    { returnDocument: 'after' }
  );
  return scan as IScan | null;
}

// ─── Reconciliation Sweeper ───

/**
 * Reconciles stale scans whose worker heartbeat has expired.
 *
 * Uses atomic conditional transitions to prevent race conditions:
 * - Verifies staleness at write time (heartbeatAt < staleThreshold)
 * - Verifies worker ownership (workerId matches stale worker)
 * - Verifies status is active (cloning/scanning/normalizing)
 *
 * If a healthy worker updates its heartbeat between the sweeper's read and write,
 * the condition no longer matches and no cleanup is performed.
 *
 * Recovery policy: Failed-finalization (not re-queueing) to prevent poison job loops.
 */
export async function reconcileStaleScans(): Promise<number> {
  const config = getQueueConfig();
  const staleThreshold = new Date(Date.now() - config.staleTimeoutMs);
  let reconciledCount = 0;

  // Find stale scans (read phase)
  const staleScans = await Scan.find({
    status: { $in: ['cloning', 'scanning', 'normalizing'] },
    heartbeatAt: { $lt: staleThreshold },
  }).lean();

  if (staleScans.length === 0) {
    return 0;
  }

  logger.warn(
    { count: staleScans.length },
    'Reconciliation sweeper detected stale scans'
  );

  for (const staleScan of staleScans) {
    const scanId = staleScan._id.toString();
    const staleWorkerId = staleScan.workerId;

    // Atomic conditional transition — verifies staleness + ownership at write time
    const result = await Scan.findOneAndUpdate(
      {
        _id: staleScan._id,
        status: { $in: ['cloning', 'scanning', 'normalizing'] },
        heartbeatAt: { $lt: staleThreshold },
        workerId: staleWorkerId,
      },
      {
        $set: {
          status: 'failed',
          error: 'Scan worker terminated unexpectedly (reconciled by sweeper)',
          completedAt: new Date(),
        },
      },
      { returnDocument: 'after' }
    );

    if (!result) {
      // Worker recovered and updated heartbeat, or scan already transitioned.
      logger.info(
        { scanId },
        'Stale scan recovered or already finalized — skipping cleanup'
      );
      continue;
    }

    // Cleanup ONLY after successful atomic transition
    logger.info({ scanId, workerId: staleWorkerId }, 'Reconciling stale scan');

    // 1. Kill orphaned Docker containers using deterministic naming
    for (const scanner of DOCKER_SCANNERS) {
      const containerName = `saferepo-scan-${scanId}-${scanner}`;
      try {
        await killDockerContainer(containerName);
      } catch (err) {
        logger.warn({ scanId, containerName, err }, 'Failed to kill orphan container');
      }
    }

    // 2. Clean workspace directory
    if (result.workspacePath) {
      try {
        await cleanupWorkspace(result.workspacePath);
      } catch (err) {
        logger.warn({ scanId, err }, 'Failed to clean orphan workspace');
      }
    }

    // 3. Purge partial findings
    try {
      await Finding.deleteMany({ scanId: result._id, userId: result.userId });
    } catch (err) {
      logger.warn({ scanId, err }, 'Failed to purge partial findings');
    }

    reconciledCount++;
    logger.info({ scanId }, 'Stale scan successfully reconciled');
  }

  return reconciledCount;
}

// ─── Worker ───

export interface ScanWorker {
  workerId: string;
  start: () => Promise<void>;
  stop: (shutdownGraceMs?: number) => Promise<void>;
  getActiveCount: () => number;
  isRunning: () => boolean;
}

/**
 * Creates and returns a scan worker instance.
 *
 * The worker polls the MongoDB queue for new scan jobs, claims them
 * atomically, and dispatches them to the orchestrator. It enforces
 * bounded concurrency (MAX_CONCURRENT_SCANS) and emits periodic
 * heartbeats for active scans.
 *
 * @param executeFn - Function that executes a claimed scan job.
 *   Receives the scan document and the workerId. Must handle its
 *   own error handling and state transitions.
 */
export function createScanWorker(
  executeFn: (scan: IScan, workerId: string, abortSignal?: AbortSignal) => Promise<void>
): ScanWorker {
  const config = getQueueConfig();
  const workerId = generateWorkerId();

  let isShuttingDown = false;
  let isStarted = false;
  const activeScans = new Map<string, AbortController>();
  let claimInProgress = false;
  let pollTimer: NodeJS.Timeout | null = null;
  let reconcileTimer: NodeJS.Timeout | null = null;
  let retentionTimer: NodeJS.Timeout | null = null;
  const heartbeatTimers = new Map<string, NodeJS.Timeout>();

  function startHeartbeat(scanId: string, abortController?: AbortController): void {
    let checking = false;
    const timer = setInterval(async () => {
      if (checking) return;
      checking = true;
      try {
        // Check for cancellation requested by user
        const wasCancelled = await checkAndHandleScanCancellation(scanId, workerId, abortController);
        if (wasCancelled) {
          logger.info({ scanId, workerId }, 'Heartbeat detected cancellation requested — aborted scan');
          stopHeartbeat(scanId);
          return;
        }

        const success = await updateScanHeartbeat(scanId, workerId);
        if (!success) {
          logger.warn({ scanId, workerId }, 'Heartbeat update failed — lease lost');
          abortController?.abort();
          stopHeartbeat(scanId);
        }
      } catch (err) {
        logger.warn({ scanId, err }, 'Heartbeat update error');
      } finally {
        checking = false;
      }
    }, config.heartbeatIntervalMs);
    timer.unref();

    heartbeatTimers.set(scanId, timer);
  }

  function stopHeartbeat(scanId: string): void {
    const timer = heartbeatTimers.get(scanId);
    if (timer) {
      clearInterval(timer);
      heartbeatTimers.delete(scanId);
    }
  }

  async function pollAndClaim(): Promise<void> {
    if (isShuttingDown || claimInProgress || activeScans.size >= config.maxConcurrentScans) return;
    claimInProgress = true;

    try {
      const scan = await claimNextScanJob(workerId);
      if (!scan) return;

      const scanId = scan._id.toString();
      const abortController = new AbortController();
      activeScans.set(scanId, abortController);

      logger.info(
        { scanId, workerId, activeScans: activeScans.size },
        'Worker claimed scan job'
      );

      // Start heartbeat for this scan with cancellation detection
      startHeartbeat(scanId, abortController);

      // Execute scan in background (don't block the poll loop)
      void Promise.resolve()
        .then(() => executeFn(scan, workerId, abortController.signal))
        .catch((err) => {
          logger.error(
            { scanId, err: err instanceof Error ? err.message : String(err) },
            'Scan execution failed unexpectedly'
          );
        })
        .finally(() => {
          stopHeartbeat(scanId);
          activeScans.delete(scanId);
          logger.info(
            { scanId, activeScans: activeScans.size },
            'Worker finished scan job'
          );
        });
    } catch (err) {
      logger.error(
        { err: err instanceof Error ? err.message : String(err) },
        'Error during poll/claim cycle'
      );
    } finally {
      claimInProgress = false;
    }
  }

  async function startPolling(): Promise<void> {
    // Immediate first poll
    await pollAndClaim();

    if (isShuttingDown) return;
    // Schedule periodic polling
    pollTimer = setInterval(async () => {
      await pollAndClaim();
    }, config.pollIntervalMs);
    pollTimer.unref();
  }

  function startReconciliation(): void {
    reconcileTimer = setInterval(async () => {
      try {
        const count = await reconcileStaleScans();
        if (count > 0) {
          logger.info({ reconciledCount: count }, 'Periodic reconciliation completed');
        }
      } catch (err) {
        logger.error(
          { err: err instanceof Error ? err.message : String(err) },
          'Periodic reconciliation failed'
        );
      }
    }, 30_000); // Every 30 seconds
    reconcileTimer.unref();
  }

  function startRetention(): void {
    retentionTimer = setInterval(async () => {
      try {
        const result = await cleanupExpiredScans();
        if (result.deletedScansCount > 0) {
          logger.info(result, 'Periodic scan retention cleanup completed');
        }
      } catch (err) {
        logger.error(
          { err: err instanceof Error ? err.message : String(err) },
          'Periodic scan retention cleanup failed'
        );
      }
    }, 24 * 60 * 60 * 1000); // Every 24 hours
    retentionTimer.unref();
  }

  return {
    workerId,

    async start(): Promise<void> {
      if (isStarted) return;
      isStarted = true;
      isShuttingDown = false;

      logger.info({ workerId }, 'Starting scan worker');

      // 1. Startup reconciliation before claiming any work
      try {
        const count = await reconcileStaleScans();
        if (count > 0) {
          logger.info({ reconciledCount: count }, 'Startup reconciliation completed');
        }
      } catch (err) {
        logger.error(
          { err: err instanceof Error ? err.message : String(err) },
          'Startup reconciliation failed'
        );
      }

      // 1b. Startup scan retention cleanup
      try {
        const retentionResult = await cleanupExpiredScans();
        if (retentionResult.deletedScansCount > 0) {
          logger.info(retentionResult, 'Startup scan retention cleanup completed');
        }
      } catch (err) {
        logger.error(
          { err: err instanceof Error ? err.message : String(err) },
          'Startup scan retention cleanup failed'
        );
      }

      if (isShuttingDown) return;
      // 2. Start periodic reconciliation & retention
      startReconciliation();
      startRetention();

      // 3. Start polling loop
      await startPolling();
    },

    async stop(shutdownGraceMs: number = 30_000): Promise<void> {
      if (!isStarted || isShuttingDown) return;
      isShuttingDown = true;

      logger.info({ workerId, activeScans: activeScans.size }, 'Initiating graceful worker shutdown');

      // Stop polling for new jobs
      if (pollTimer) {
        clearInterval(pollTimer);
        pollTimer = null;
      }

      // Stop reconciliation timer
      if (reconcileTimer) {
        clearInterval(reconcileTimer);
        reconcileTimer = null;
      }

      // Stop retention timer
      if (retentionTimer) {
        clearInterval(retentionTimer);
        retentionTimer = null;
      }

      // Wait for active scans to complete (with grace period)
      const graceDeadline = Date.now() + shutdownGraceMs;
      while ((claimInProgress || activeScans.size > 0) && Date.now() < graceDeadline) {
        await new Promise((r) => setTimeout(r, Math.min(100, graceDeadline - Date.now())));
      }

      if (claimInProgress || activeScans.size > 0) {
        logger.warn({ activeScans: activeScans.size }, 'Shutdown grace period expired');
        const cleanupDeadline = Date.now() + SHUTDOWN_CLEANUP_MS;
        while ((claimInProgress || activeScans.size > 0) && Date.now() < cleanupDeadline) {
          for (const controller of activeScans.values()) {
            if (!controller.signal.aborted) controller.abort(new WorkerShutdownError());
          }
          await new Promise((r) => setTimeout(r, Math.min(100, cleanupDeadline - Date.now())));
        }
      }

      // Clean up remaining heartbeat timers
      for (const [scanId, timer] of heartbeatTimers) {
        clearInterval(timer);
        heartbeatTimers.delete(scanId);
      }

      isStarted = false;
      if (claimInProgress || activeScans.size > 0) {
        throw new Error('Worker cleanup did not finish before the shutdown deadline');
      }
      logger.info({ workerId }, 'Worker shutdown complete');
    },

    getActiveCount: () => activeScans.size,
    isRunning: () => isStarted && !isShuttingDown,
  };
}

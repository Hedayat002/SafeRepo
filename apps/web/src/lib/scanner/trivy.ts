import { constants, createWriteStream } from 'fs';
import fs from 'fs/promises';
import { pipeline } from 'stream/promises';
import path from 'path';
import { z } from 'zod';
import { runDockerScanner, ScannerTimeoutError, OutputSizeExceededError } from './runner';
import {
  getTrivyCachePath,
  getTrivyScannerIdentity,
  TRIVY_CACHE_FILE_LIMIT,
  TRIVY_CACHE_MOUNT,
} from './workspace';
import type { FindingSeverity, ScannerResult } from '@/types';
import { logger } from '@/lib/logger';
import { env } from '@/lib/env';

/**
 * Normalized vulnerability finding extracted from Trivy output.
 */
export interface TrivyVulnerabilityFinding {
  vulnerabilityId: string;
  canonicalId: string;
  package: string;
  packageVersion: string;
  fixedVersion?: string;
  severity: FindingSeverity;
  title: string;
  description: string;
  target: string;
  remediation?: string;
  aliases: string[];
  rawVulnerability: unknown;
}

export type TrivyScannerResult = ScannerResult<TrivyVulnerabilityFinding>;

export interface ExecuteTrivyScanOptions {
  scanId: string;
  userId: string;
  workspacePath: string;
  trivyDbPath?: string;
  image?: string;
  timeoutMs?: number;
  signal?: AbortSignal;
  memoryLimit?: string;
}

/**
 * Maps Trivy raw severity string to SafeRepo's 5-level severity model.
 */
export function mapTrivySeverity(rawSeverity?: string): FindingSeverity {
  if (!rawSeverity) return 'medium';

  switch (rawSeverity.trim().toUpperCase()) {
    case 'CRITICAL':
      return 'critical';
    case 'HIGH':
      return 'high';
    case 'MEDIUM':
      return 'medium';
    case 'LOW':
      return 'low';
    case 'UNKNOWN':
    case 'INFO':
      return 'info';
    default:
      return 'medium';
  }
}

/**
 * Resolves a canonical vulnerability ID, prioritizing standard CVE IDs over vendor/ecosystem IDs.
 */
export function resolveCanonicalVulnerabilityId(
  vulnerabilityId: string,
  aliases: string[] = []
): string {
  const cveRegex = /^CVE-\d{4}-\d+$/i;
  const allIds = [vulnerabilityId, ...aliases].map((id) => id.trim());

  const cveMatches = allIds.filter((id) => cveRegex.test(id));
  if (cveMatches.length > 0) {
    // Deterministic selection: pick the first CVE, normalized to uppercase
    return cveMatches[0]!.toUpperCase();
  }

  return vulnerabilityId.trim().toUpperCase();
}

/**
 * Validates and normalizes Trivy target manifest paths.
 *
 * Security Invariants:
 * - Paths MUST resolve strictly inside the /src container mount.
 * - Traversal attempts (e.g. "../../etc/passwd", "/src/../../etc/passwd") MUST be REJECTED (returns null).
 * - Absolute paths outside /src (e.g. "/etc/shadow", "C:\Windows\...") MUST be REJECTED (returns null).
 * - Traversal components are NEVER stripped into synthetic basenames.
 *
 * Returns normalized workspace-relative path (e.g. "package-lock.json") or null if invalid/rejected.
 */
export function validateAndNormalizeTrivyTargetPath(rawTarget?: string): string | null {
  if (!rawTarget || typeof rawTarget !== 'string') return null;

  const trimmed = rawTarget.trim();
  if (!trimmed) return null;

  // Reject Windows drive paths (e.g. C:\Windows\...)
  if (/^[a-zA-Z]:[/\\]/.test(trimmed)) {
    return null;
  }

  // Normalize slashes to POSIX
  const posixPath = trimmed.replace(/\\/g, '/');

  // Must resolve strictly within /src container mount
  const base = '/src';
  let resolved: string;
  if (posixPath.startsWith('/')) {
    resolved = path.posix.normalize(posixPath);
  } else {
    resolved = path.posix.normalize(path.posix.join(base, posixPath));
  }

  // Enforce boundary: resolved path must be a child of /src (start with "/src/")
  if (!resolved.startsWith(base + '/')) {
    // Traversal outside /src or root /src itself
    return null;
  }

  // Extract relative path inside /src
  const relative = resolved.substring(base.length + 1);

  // Reject empty or invalid relative remnants
  if (!relative || relative.startsWith('..') || path.posix.isAbsolute(relative)) {
    return null;
  }

  return relative;
}

/**
 * Normalizes Trivy target manifest paths.
 * Returns normalized workspace-relative path or null if rejected.
 */
export function normalizeTrivyTargetPath(rawTarget?: string): string | null {
  return validateAndNormalizeTrivyTargetPath(rawTarget);
}

/**
 * Validates the existence, structure, and readability of the Trivy offline vulnerability database.
 * Requires BOTH non-empty `trivy.db` binary and valid `metadata.json` schema.
 * Does not throw exceptions; returns a typed operational validation result.
 */
export async function validateTrivyDb(
  dbPath?: string
): Promise<{ valid: boolean; reason?: string }> {
  if (!dbPath || !dbPath.trim()) {
    return {
      valid: false,
      reason: 'Trivy offline vulnerability database not found at TRIVY_DB_PATH',
    };
  }

  const resolved = path.resolve(dbPath.trim());

  try {
    const stats = await fs.stat(resolved);
    if (!stats.isDirectory()) {
      return {
        valid: false,
        reason: 'Trivy offline vulnerability database not found at TRIVY_DB_PATH',
      };
    }

    // Check read permission on the directory
    await fs.access(resolved, fs.constants.R_OK);

    // 1. Validate trivy.db (must exist, be a file, be readable, and non-empty)
    const dbFilePath = path.join(resolved, 'trivy.db');
    try {
      const dbStat = await fs.lstat(dbFilePath);
      if (!dbStat.isFile() || dbStat.size === 0) {
        return {
          valid: false,
          reason: 'Trivy database file (trivy.db) is missing or empty',
        };
      }
      if (dbStat.size > TRIVY_CACHE_FILE_LIMIT) {
        return { valid: false, reason: 'Trivy database exceeds the supported cache size' };
      }
      await fs.access(dbFilePath, fs.constants.R_OK);
    } catch {
      return {
        valid: false,
        reason: 'Trivy database file (trivy.db) is missing or empty',
      };
    }

    // 2. Verify the expected database format and update window.
    const metadataFilePath = path.join(resolved, 'metadata.json');
    try {
      const metaStat = await fs.lstat(metadataFilePath);
      if (!metaStat.isFile() || metaStat.size === 0 || metaStat.size > 16 * 1024) {
        return {
          valid: false,
          reason: 'Trivy database metadata (metadata.json) is missing or invalid',
        };
      }
      await fs.access(metadataFilePath, fs.constants.R_OK);

      const metaContent = await fs.readFile(metadataFilePath, 'utf-8');
      const metadata = z.object({
        Version: z.literal(2),
        UpdatedAt: z.string().datetime({ offset: true }),
        NextUpdate: z.string().datetime({ offset: true }),
      }).safeParse(JSON.parse(metaContent));
      if (!metadata.success) {
        return { valid: false, reason: 'Trivy database metadata (metadata.json) is missing or invalid' };
      }
      const updatedAt = Date.parse(metadata.data.UpdatedAt);
      const nextUpdate = Date.parse(metadata.data.NextUpdate);
      const now = Date.now();
      if (!Number.isFinite(updatedAt) || !Number.isFinite(nextUpdate) ||
          updatedAt > now + 5 * 60_000 || now - updatedAt > 48 * 60 * 60_000 || nextUpdate <= now) {
        return { valid: false, reason: 'Trivy offline vulnerability database is stale or has invalid timestamps' };
      }
    } catch {
      return {
        valid: false,
        reason: 'Trivy database metadata (metadata.json) is missing or invalid',
      };
    }

    return { valid: true };
  } catch {
    return {
      valid: false,
      reason: 'Trivy offline vulnerability database not found at TRIVY_DB_PATH',
    };
  }
}

async function stageTrivyDatabase(sourceDir: string, cachePath: string, signal: AbortSignal): Promise<void> {
  const cacheDbPath = path.join(cachePath, 'db');
  await fs.mkdir(cacheDbPath, { mode: 0o755 });
  const sourceMetadataPath = path.join(sourceDir, 'metadata.json');
  const metadata = await fs.readFile(sourceMetadataPath);
  if (metadata.length > 16 * 1024) throw new Error('Trivy database metadata exceeds the supported size');

  const input = await fs.open(path.join(sourceDir, 'trivy.db'), constants.O_RDONLY | constants.O_NOFOLLOW);
  const outputPath = path.join(cacheDbPath, 'trivy.db');
  try {
    const info = await input.stat();
    if (!info.isFile() || info.size === 0 || info.size > TRIVY_CACHE_FILE_LIMIT) {
      throw new Error('Trivy database exceeds the supported cache size or has changed');
    }

    // Bound the number of bytes copied even if the operator file changes while open.
    await pipeline(
      input.createReadStream({ end: info.size - 1, autoClose: false }),
      createWriteStream(outputPath, { flags: 'wx', mode: 0o600 }),
      { signal }
    );
    const finalInfo = await input.stat();
    const outputInfo = await fs.stat(outputPath);
    if (info.size !== finalInfo.size || info.mtimeMs !== finalInfo.mtimeMs ||
        info.ctimeMs !== finalInfo.ctimeMs || outputInfo.size !== info.size) {
      throw new Error('Trivy database changed while being copied');
    }
  } finally {
    await input.close();
  }

  if (!metadata.equals(await fs.readFile(sourceMetadataPath))) {
    throw new Error('Trivy database metadata changed while being copied');
  }
  await fs.writeFile(path.join(cacheDbPath, 'metadata.json'), metadata, { flag: 'wx', mode: 0o444 });
  // The cache directory and metadata belong to the worker and cannot be
  // changed by the scanner. The shared group can update the Bolt DB only.
  await fs.chmod(outputPath, 0o660);
  const validation = await validateTrivyDb(cacheDbPath);
  if (!validation.valid) throw new Error('Copied Trivy database did not pass validation');
}

const vulnerabilitySchema = z.object({
  VulnerabilityID: z.string().trim().min(1),
  PkgName: z.string().trim().min(1),
  InstalledVersion: z.string().optional(),
  FixedVersion: z.string().optional(),
  Severity: z.string().optional(),
  Title: z.string().optional(),
  Description: z.string().optional(),
  Aliases: z.array(z.string()).optional(),
});
const reportSchema = z.object({
  SchemaVersion: z.literal(2),
  Results: z.array(z.object({
    Target: z.string().min(1),
    Vulnerabilities: z.array(vulnerabilitySchema).optional(),
  })).optional(),
});

/**
 * Parses and normalizes raw Trivy JSON output.
 * Throws controlled Error if JSON is malformed.
 */
export function parseTrivyJsonOutput(
  stdout: string,
  workspacePath?: string
): TrivyVulnerabilityFinding[] {
  if (workspacePath) {
    logger.debug({ workspacePath }, 'Parsing Trivy output for workspace');
  }
  let payload: unknown;
  try {
    payload = JSON.parse(stdout);
  } catch {
    throw new Error('Failed to parse Trivy output: Invalid JSON');
  }

  const report = reportSchema.safeParse(payload);
  if (!report.success) throw new Error('Trivy returned an invalid scan report');

  const findings: TrivyVulnerabilityFinding[] = [];

  for (const result of report.data.Results ?? []) {
    const target = normalizeTrivyTargetPath(result.Target);
    if (!target) throw new Error('Trivy reported a target outside the workspace');

    for (const vuln of result.Vulnerabilities ?? []) {
      const vulnerabilityId = vuln.VulnerabilityID.trim();
      const rawAliases = Array.isArray(vuln.Aliases) ? vuln.Aliases.filter((a): a is string => typeof a === 'string') : [];
      const canonicalId = resolveCanonicalVulnerabilityId(vulnerabilityId, rawAliases);

      const pkgName = vuln.PkgName.trim().toLowerCase();
      const installedVersion = (vuln.InstalledVersion ?? 'unknown').trim();
      const fixedVersion = vuln.FixedVersion ? vuln.FixedVersion.trim() : undefined;

      const severity = mapTrivySeverity(vuln.Severity);

      const title = vuln.Title
        ? vuln.Title.trim().substring(0, 120)
        : `${canonicalId} in ${pkgName}`;

      const description = vuln.Description ? vuln.Description.trim() : title;

      const remediation = fixedVersion
        ? `Upgrade ${pkgName} to ${fixedVersion}`
        : `No fixed version available for ${canonicalId}`;

      // Build deduplicated aliases list containing all known IDs
      const aliases = Array.from(new Set([vulnerabilityId, ...rawAliases]));

      findings.push({
        vulnerabilityId,
        canonicalId,
        package: pkgName,
        packageVersion: installedVersion,
        fixedVersion,
        severity,
        title,
        description,
        target,
        remediation,
        aliases,
        rawVulnerability: vuln,
      });
    }
  }

  return findings;
}

/**
 * Executes Trivy SCA filesystem scan inside Stage 1 Docker isolation.
 *
 * Enforces:
 * - Offline DB availability validation before container spawn
 * - Hardened non-root Stage 1 isolation (--network=none, --read-only)
 * - Disk-backed per-scan database copy with a file-size limit
 * - Resource limits and timeouts
 * - Explicit discriminated union ScannerResult
 */
export async function executeTrivyScan(
  options: ExecuteTrivyScanOptions
): Promise<TrivyScannerResult> {
  const {
    scanId,
    userId,
    workspacePath,
    trivyDbPath = env.TRIVY_DB_PATH,
    image = env.TRIVY_IMAGE,
    timeoutMs = env.TRIVY_TIMEOUT_MS,
    signal,
    memoryLimit = env.TRIVY_MEMORY_LIMIT,
  } = options;

  const startTime = Date.now();

  logger.info({ scanId, userId, workspacePath, trivyDbPath }, 'Evaluating Trivy offline DB availability');

  // Step 1: Evaluate Trivy DB availability
  const dbValidation = env.SCAN_WORKSPACE_VOLUME && !env.TRIVY_DB_VOLUME
    ? { valid: false, reason: 'Trivy offline vulnerability database volume is not configured' }
    : await validateTrivyDb(trivyDbPath);
  if (!dbValidation.valid) {
    logger.warn(
      { scanId, trivyDbPath, reason: dbValidation.reason },
      'Trivy offline database unavailable; returning typed unavailable result'
    );
    return {
      status: 'unavailable',
      scanner: 'trivy',
      reason: dbValidation.reason ?? 'Trivy offline vulnerability database not found at TRIVY_DB_PATH',
    };
  }

  // Step 2: Build Stage 1 Docker arguments and spawn container
  logger.info({ scanId, image, timeoutMs }, 'Executing Trivy inside Stage 1 Docker container');

  let cachePath: string | undefined;
  const timeoutSignal = AbortSignal.timeout(timeoutMs);
  const scanSignal = signal ? AbortSignal.any([signal, timeoutSignal]) : timeoutSignal;

  try {
    const scratchPath = getTrivyCachePath(workspacePath);
    await fs.mkdir(scratchPath, { mode: 0o755 });
    cachePath = scratchPath;
    await stageTrivyDatabase(path.resolve(trivyDbPath!.trim()), cachePath, scanSignal);
    const { uid, gid } = getTrivyScannerIdentity();

    const runnerResult = await runDockerScanner({
      scanId,
      scannerName: 'trivy',
      workspacePath,
      image,
      entrypoint: '/bin/sh',
      commandArgs: [
        '-ceu',
        'printf "%s\n" "{}" > /tmp/trivy.yaml; exec /usr/local/bin/trivy "$@"',
        'saferepo-trivy',
        'fs',
        '--config', '/tmp/trivy.yaml',
        '--ignorefile', '/dev/null',
        '--cache-backend', 'memory',
        '--format', 'json',
        '--offline-scan',
        '--skip-db-update',
        '--skip-java-db-update',
        '--scanners', 'vuln',
        '/src',
      ],
      timeoutMs,
      signal: scanSignal,
      memoryLimit,
      homeTmpfs: `/home/scanner:rw,noexec,nosuid,nodev,size=32m,uid=${uid},gid=${gid}`,
      extraEnv: {
        HOME: '/home/scanner',
        TRIVY_CACHE_DIR: TRIVY_CACHE_MOUNT,
      },
      trivyCache: true,
    });

    if (runnerResult.exitCode !== 0) {
      const durationMs = Date.now() - startTime;
      logger.warn(
        { scanId, exitCode: runnerResult.exitCode },
        'Trivy scanner container exited with non-zero code'
      );
      return {
        status: 'failed',
        scanner: 'trivy',
        error: `Trivy exited with non-zero exit code ${runnerResult.exitCode}`,
        durationMs,
      };
    }

    const findings = parseTrivyJsonOutput(runnerResult.stdout, workspacePath);
    const durationMs = runnerResult.durationMs ?? (Date.now() - startTime);

    logger.info(
      { scanId, matchesCount: findings.length, durationMs },
      'Trivy scan completed successfully'
    );

    return {
      status: 'success',
      scanner: 'trivy',
      findings,
      durationMs,
      rawMatchesCount: findings.length,
    };
  } catch (err: unknown) {
    const durationMs = Date.now() - startTime;

    if (err instanceof ScannerTimeoutError || scanSignal.aborted) {
      logger.error({ scanId, timeoutMs }, 'Trivy scanner container timed out');
      return {
        status: 'failed',
        scanner: 'trivy',
        error: `Trivy scan timed out after ${timeoutMs}ms`,
        durationMs,
      };
    }

    if (err instanceof OutputSizeExceededError) {
      logger.error({ scanId }, 'Trivy scanner stdout exceeded buffer limit');
      return {
        status: 'failed',
        scanner: 'trivy',
        error: err.message,
        durationMs,
      };
    }

    logger.error({ scanId }, 'Trivy scanner failed to execute or returned an invalid report');

    return {
      status: 'failed',
      scanner: 'trivy',
      error: 'Trivy scanner failed to execute or returned an invalid report',
      durationMs,
    };
  } finally {
    if (cachePath) {
      try {
        await fs.rm(cachePath, { recursive: true, force: true });
      } catch {
        logger.warn({ scanId }, 'Could not clean up the Trivy database copy');
      }
    }
  }
}

import fs from 'fs/promises';
import path from 'path';
import { z } from 'zod';
import { runDockerScanner, ScannerTimeoutError, OutputSizeExceededError } from './runner';
import type { GitleaksRawFinding, ScannerResult } from '@/types';
import type { NormalizedFindingInput } from './normalizer';
import { normalizeGitleaksOutput } from './normalizer';
import { logger } from '@/lib/logger';
import { env } from '@/lib/env';

export interface ExecuteGitleaksScanOptions {
  scanId: string;
  userId: string;
  workspacePath: string;
  image?: string;
  timeoutMs?: number;
  signal?: AbortSignal;
  memoryLimit?: string;
}

export type GitleaksScannerResult = ScannerResult<NormalizedFindingInput>;

const LEAKS_FOUND_EXIT_CODE = 42;
const findingSchema = z.object({
  RuleID: z.string().min(1),
  File: z.string().min(1),
  StartLine: z.number().int().positive(),
  EndLine: z.number().int().optional(),
  StartColumn: z.number().int().optional(),
  EndColumn: z.number().int().optional(),
  Entropy: z.number().optional(),
  Description: z.string().optional(),
  Tags: z.array(z.string()).optional(),
});

/**
 * Builds deterministic command arguments for Gitleaks inside the container.
 * Enforces native process-boundary redaction and quiet execution flags.
 */
export function buildGitleaksCommandArgs(): string[] {
  return [
    'dir',
    '/src',
    '--report-format',
    'json',
    '--report-path',
    '-',
    '--redact',
    '--ignore-gitleaks-allow',
    '--exit-code',
    String(LEAKS_FOUND_EXIT_CODE),
    '--no-banner',
    '--no-color',
  ];
}

/**
 * Parses raw Gitleaks JSON report output strictly in memory.
 *
 * Security Invariants:
 * - Parsed in-memory; raw stdout is never persisted or logged.
 * - Null findings are the scanner's valid encoding of an empty result.
 * - Throws sanitized Error if JSON is malformed (never echoes raw output in error message).
 */
export function parseGitleaksJsonOutput(stdout: string): GitleaksRawFinding[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(stdout);
  } catch {
    throw new Error('Failed to parse Gitleaks output: Invalid JSON structure');
  }

  if (parsed === null) return [];
  if (!Array.isArray(parsed)) {
    throw new Error('Failed to parse Gitleaks output: Expected JSON array');
  }

  const result = z.array(findingSchema).safeParse(parsed);
  if (!result.success) throw new Error('Failed to parse Gitleaks output: Invalid finding');
  return result.data;
}

/**
 * Executes a Gitleaks secret detection scan inside a hardened Stage 1 Docker container.
 *
 * Security & Isolation Invariants:
 * - Process-boundary native secret redaction via `--redact`.
 * - `--network=none` (strictly zero network access).
 * - `--read-only` root filesystem.
 * - `--tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m`.
 * - Dropped capabilities (`--cap-drop=ALL`) and unprivileged user `1000:1000`.
 * - Resource limits (`--cpus=1`, `--memory=512m`, `--pids-limit=256`, 10MB stdout limit).
 * - Hard timeout with automatic container termination (`docker kill` + SIGKILL).
 * - Sensitive raw output protection: raw stdout and stderr are NEVER logged or exposed in exceptions.
 * - Exit-code semantics:
 *     - Exit 0: Clean scan (success, 0 findings)
 *     - Exit 42: Finding-positive scan
 *     - Other exits: Operational or configuration failure
 */
export async function executeGitleaksScan(
  options: ExecuteGitleaksScanOptions
): Promise<GitleaksScannerResult> {
  const {
    scanId,
    userId,
    workspacePath,
    image = env.GITLEAKS_IMAGE,
    timeoutMs = env.GITLEAKS_TIMEOUT_MS,
    signal,
    memoryLimit = env.GITLEAKS_MEMORY_LIMIT,
  } = options;

  const startTime = Date.now();

  logger.info(
    { scanId, scanner: 'gitleaks', image, timeoutMs },
    'Starting hardened Stage 1 Gitleaks secret scan'
  );

  const commandArgs = buildGitleaksCommandArgs();

  try {
    // Gitleaks 8.24 automatically reads these files from the target. A
    // repository-controlled policy can suppress findings, so surface an
    // unavailable scan until an isolated scanner configuration can ignore it.
    for (const filename of ['.gitleaks.toml', '.gitleaksignore']) {
      try {
        await fs.lstat(path.join(workspacePath, filename));
        return {
          status: 'unavailable',
          scanner: 'gitleaks',
          reason: 'Repository-local Gitleaks configuration can suppress findings',
        };
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err;
      }
    }

    const runnerResult = await runDockerScanner({
      scanId,
      scannerName: 'gitleaks',
      workspacePath,
      image,
      commandArgs,
      timeoutMs,
      signal,
      memoryLimit,
      homeTmpfs: '/home/gitleaks:rw,noexec,nosuid,nodev,size=32m,uid=1000,gid=1000',
      extraEnv: {
        HOME: '/tmp',
      },
    });

    const durationMs = runnerResult.durationMs ?? Date.now() - startTime;
    const exitCode = runnerResult.exitCode;

    if (exitCode === 0 || exitCode === LEAKS_FOUND_EXIT_CODE) {
      let rawFindings: GitleaksRawFinding[] = [];
      try {
        rawFindings = parseGitleaksJsonOutput(runnerResult.stdout);
        if ((rawFindings.length > 0) !== (exitCode === LEAKS_FOUND_EXIT_CODE)) {
          throw new Error('Gitleaks report does not match its exit status');
        }
      } catch (parseErr) {
        logger.error(
          { scanId, scanner: 'gitleaks', exitCode },
          'Failed to parse Gitleaks output'
        );
        return {
          status: 'failed',
          scanner: 'gitleaks',
          error:
            parseErr instanceof Error
              ? parseErr.message
              : 'Failed to parse Gitleaks output',
          durationMs,
        };
      }

      // Normalize findings with double redaction and deduplication
      const normalizedResult = normalizeGitleaksOutput(scanId, userId, rawFindings);

      logger.info(
        {
          scanId,
          scanner: 'gitleaks',
          exitCode,
          matchesCount: rawFindings.length,
          normalizedCount: normalizedResult.findings.length,
          durationMs,
        },
        'Gitleaks secret scan completed successfully'
      );

      return {
        status: 'success',
        scanner: 'gitleaks',
        findings: normalizedResult.findings,
        durationMs,
        rawMatchesCount: rawFindings.length,
      };
    }

    logger.warn(
      { scanId, scanner: 'gitleaks', exitCode, durationMs },
      'Gitleaks scanner exited with fatal non-zero code'
    );

    return {
      status: 'failed',
      scanner: 'gitleaks',
      error: `Gitleaks execution failed (exit code ${exitCode})`,
      durationMs,
    };
  } catch (err: unknown) {
    const durationMs = Date.now() - startTime;

    if (err instanceof ScannerTimeoutError) {
      logger.error(
        { scanId, scanner: 'gitleaks', timeoutMs },
        'Gitleaks scanner container timed out'
      );
      return {
        status: 'failed',
        scanner: 'gitleaks',
        error: `Gitleaks scan timed out after ${timeoutMs}ms`,
        durationMs,
      };
    }

    if (err instanceof OutputSizeExceededError) {
      logger.error(
        { scanId, scanner: 'gitleaks' },
        'Gitleaks scanner output exceeded buffer limit'
      );
      return {
        status: 'failed',
        scanner: 'gitleaks',
        error: err.message,
        durationMs,
      };
    }

    logger.error({ scanId, scanner: 'gitleaks' }, 'Gitleaks scanner could not execute');

    return {
      status: 'failed',
      scanner: 'gitleaks',
      error: 'Gitleaks scanner could not execute',
      durationMs,
    };
  }
}

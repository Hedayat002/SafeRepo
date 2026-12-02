import path from 'path';
import { z } from 'zod';
import { runDockerScanner } from './runner';
import { normalizeSemgrepOutput, type NormalizationResult } from './normalizer';
import { logger } from '@/lib/logger';
import { env } from '@/lib/env';

export interface ExecuteSemgrepScanOptions {
  scanId: string;
  userId: string;
  workspacePath: string;
  rulesPath?: string;
  timeoutMs?: number;
  signal?: AbortSignal;
  memoryLimit?: string;
}

const positionSchema = z.object({ line: z.number().int(), col: z.number().int(), offset: z.number().int() });
const reportSchema = z.object({
  results: z.array(z.object({
    check_id: z.string().min(1),
    path: z.string().min(1),
    start: positionSchema,
    end: positionSchema,
    extra: z.object({
      message: z.string(),
      severity: z.string(),
      metadata: z.record(z.string(), z.unknown()).optional(),
      lines: z.string().optional(),
      fix: z.string().optional(),
    }),
  })),
  errors: z.array(z.unknown()).optional(),
});

export interface ExecuteSemgrepScanResult {
  normalization: NormalizationResult;
  durationMs: number;
  rawStdoutLength: number;
}

/**
 * Resolves the default offline Semgrep rules directory.
 */
export function getDefaultRulesPath(): string {
  // Points to apps/web/src/lib/scanner/rules/semgrep
  return path.resolve(process.cwd(), 'src/lib/scanner/rules/semgrep');
}

/**
 * Executes a Semgrep SAST scan inside a hardened Stage 1 Docker container
 * and normalizes the results.
 */
export async function executeSemgrepScan(
  options: ExecuteSemgrepScanOptions
): Promise<ExecuteSemgrepScanResult> {
  const {
    scanId,
    userId,
    workspacePath,
    rulesPath = env.SCAN_WORKSPACE_VOLUME ? undefined : getDefaultRulesPath(),
    signal,
    timeoutMs = env.SEMGREP_TIMEOUT_MS,
    memoryLimit = env.SEMGREP_MEMORY_LIMIT,
  } = options;

  logger.info({ scanId, workspacePath, rulesPath }, 'Starting Semgrep scan execution');

  // Command arguments for Semgrep inside container
  const commandArgs = [
    'semgrep',
    'scan',
    '--json',
    '--config', '/rules',
    '--no-git-ignore',
    '--disable-nosem',
    '--strict',
    '--disable-version-check',
    '--metrics=off',
    '/src',
  ];

  const runnerResult = await runDockerScanner({
    scanId,
    scannerName: 'semgrep',
    workspacePath,
    rulesPath,
    commandArgs,
    timeoutMs,
    signal,
    memoryLimit,
  });

  const { stdout, exitCode, durationMs } = runnerResult;

  if (exitCode !== 0 && exitCode !== 1) {
    logger.error({ scanId, exitCode }, 'Semgrep scanner failed');
    throw new Error(`Semgrep execution failed (exit code ${exitCode})`);
  }

  let payload: unknown;
  try {
    payload = JSON.parse(stdout);
  } catch {
    throw new Error('Failed to parse Semgrep JSON output');
  }
  const report = reportSchema.safeParse(payload);
  if (!report.success || report.data.errors?.length || (exitCode === 1 && report.data.results.length === 0)) {
    throw new Error('Semgrep returned an incomplete or invalid report');
  }

  const normalization = normalizeSemgrepOutput(scanId, userId, { results: report.data.results });

  logger.info(
    {
      scanId,
      totalFindings: normalization.summary.total,
      critical: normalization.summary.critical,
      high: normalization.summary.high,
      medium: normalization.summary.medium,
      low: normalization.summary.low,
      info: normalization.summary.info,
      durationMs,
    },
    'Semgrep scan completed and normalized successfully'
  );

  return {
    normalization,
    durationMs,
    rawStdoutLength: stdout.length,
  };
}

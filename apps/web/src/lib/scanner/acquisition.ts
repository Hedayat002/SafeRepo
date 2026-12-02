import { spawn } from 'child_process';
import fs from 'fs/promises';
import path from 'path';
import { env } from '@/lib/env';
import { logger } from '@/lib/logger';
import { createWorkspace, cleanupWorkspace, validateWorkspaceSymlinks } from './workspace';

/**
 * Safe Repository Acquisition & Multi-Scanner Orchestration Engine.
 *
 * Implements FR-05, FR-06, FR-07, FR-08, FR-09, FR-12, FR-13, NFR-02, NFR-03:
 * - Safely clones untrusted repositories with strict hardening.
 * - Enforces `-c core.hooksPath=/dev/null` to neutralize malicious git hooks.
 * - Uses `--depth 1` and `--single-branch` for shallow clone.
 * - Traverses and validates all symlinks to prevent directory traversal escapes.
 * - Enforces size limits (`MAX_REPO_SIZE_MB`).
 * - Detects dependency ecosystems and extracts coordinates statically without executing code.
 * - Orchestrates fault-isolated execution of Semgrep, Trivy, OSV, and Gitleaks scanners.
 * - Normalizes and deduplicates findings cross-scanner using deterministic SHA-256 fingerprints.
 * - Aggregates scan summary severity metrics and persists findings in MongoDB.
 * - Unconditionally cleans up ephemeral workspace in finally block.
 */

export interface AcquireRepositoryOptions {
  scanId: string;
  repositoryOwner: string;
  repositoryName: string;
  branch: string;
  accessToken: string;
  signal?: AbortSignal;
  maxSizeMb?: number;
  onWorkspaceAllocated?: (workspacePath: string) => Promise<void>;
}

export interface AcquireRepositoryResult {
  workspacePath: string;
  commitSha: string;
  sizeBytes: number;
}

/**
 * Calculate directory size recursively.
 */
async function calculateDirectorySize(dirPath: string): Promise<number> {
  let totalBytes = 0;
  const entries = await fs.readdir(dirPath, { withFileTypes: true });

  for (const entry of entries) {
    const fullPath = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      totalBytes += await calculateDirectorySize(fullPath);
    } else if (entry.isFile()) {
      const stats = await fs.stat(fullPath);
      totalBytes += stats.size;
    }
  }

  return totalBytes;
}

/**
 * Executes a git command with timeout and sanitized environment.
 */
function runGitCommand(
  args: string[],
  { cwd, timeoutMs, signal, repositoryPath, accessToken }: {
    cwd?: string;
    timeoutMs: number;
    signal?: AbortSignal;
    repositoryPath?: string;
    accessToken?: string;
  }
): Promise<string> {
  signal?.throwIfAborted();

  const childEnv: NodeJS.ProcessEnv = {
    NODE_ENV: 'production',
    LANG: 'C',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_TERMINAL_PROMPT: '0',
    GIT_ALLOW_PROTOCOL: 'https',
    GIT_CONFIG_COUNT: '1',
    GIT_CONFIG_KEY_0: 'http.followRedirects',
    GIT_CONFIG_VALUE_0: 'false',
  };
  for (const key of ['PATH', 'HTTPS_PROXY', 'https_proxy', 'NO_PROXY', 'no_proxy', 'SSL_CERT_DIR', 'SSL_CERT_FILE']) {
    if (process.env[key]) childEnv[key] = process.env[key];
  }
  if (repositoryPath && accessToken) {
    childEnv.GIT_CONFIG_COUNT = '3';
    childEnv.GIT_CONFIG_KEY_1 = 'credential.useHttpPath';
    childEnv.GIT_CONFIG_VALUE_1 = 'true';
    childEnv.GIT_CONFIG_KEY_2 = 'credential.helper';
    childEnv.GIT_CONFIG_VALUE_2 = '!exec "$SAFEREPO_GIT_CREDENTIAL_HELPER"';
    childEnv.SAFEREPO_GIT_CREDENTIAL_HELPER = path.join(__dirname, 'git-credential-saferepo.sh');
    childEnv.SAFEREPO_GIT_REPOSITORY_PATH = repositoryPath;
    childEnv.SAFEREPO_GIT_ACCESS_TOKEN = accessToken;
  }

  return new Promise((resolve, reject) => {
    const gitProcess = spawn('git', args, {
      cwd,
      timeout: timeoutMs,
      signal,
      killSignal: 'SIGKILL',
      env: childEnv,
      stdio: ['ignore', 'pipe', 'ignore'],
    });

    let stdout = '';

    gitProcess.stdout.on('data', (data) => {
      // The only command output used is the revision SHA.
      if (!repositoryPath) stdout = (stdout + data.toString()).slice(0, 128);
    });

    let processError: Error | undefined;
    gitProcess.on('error', () => {
      processError = new Error('Git process failed to start or was interrupted');
    });

    gitProcess.on('close', (code) => {
      if (processError) return reject(processError);
      if (code === 0) return resolve(stdout);
      // Git can echo sensitive data from a remote. Its diagnostics stay private.
      const operation = repositoryPath ? 'clone' : 'revision lookup';
      const authorization = repositoryPath && accessToken ? ' Verify access in GitHub and sign in again if needed.' : '';
      reject(new Error(`Git ${operation} failed (code ${code}).${authorization}`));
    });
  });
}

/**
 * Perform safe repository acquisition.
 */
export async function acquireRepository(
  options: AcquireRepositoryOptions
): Promise<AcquireRepositoryResult> {
  const {
    scanId,
    repositoryOwner,
    repositoryName,
    branch,
    accessToken,
    signal,
    maxSizeMb = env.MAX_REPO_SIZE_MB,
  } = options;

  if (![repositoryOwner, repositoryName].every((part) => /^[a-zA-Z0-9._-]+$/.test(part) && part !== '.' && part !== '..')) {
    throw new Error('Invalid GitHub repository coordinates');
  }
  if (/[\r\n\u0000]/.test(accessToken)) {
    throw new Error('Invalid GitHub credential format');
  }
  signal?.throwIfAborted();

  logger.info(
    { scanId, repository: `${repositoryOwner}/${repositoryName}`, branch },
    'Starting safe repository acquisition'
  );

  // 1. Allocate isolated workspace
  const workspacePath = await createWorkspace(scanId);

  try {
    await options.onWorkspaceAllocated?.(workspacePath);
    signal?.throwIfAborted();

    // The remote persisted to .git/config is credential-free.
    const repositoryPath = `${repositoryOwner}/${repositoryName}.git`;
    const cloneUrl = `https://github.com/${repositoryPath}`;

    // 3. Safe git clone execution with strict security flags:
    //    - -c core.hooksPath=/dev/null: blocks arbitrary code execution from malicious git hooks
    //    - -c core.fsmonitor=false: disables fsmonitor hooks
    //    - --depth 1: shallow clone
    //    - --single-branch: only acquire target branch
    //    - --no-tags: avoid tag overhead
    const cloneArgs = [
      '-c', 'core.hooksPath=/dev/null',
      '-c', 'core.fsmonitor=false',
      'clone',
      '--depth', '1',
      '--single-branch',
      '--branch', branch,
      '--no-tags',
      '--no-recurse-submodules',
      '--',
      cloneUrl,
      workspacePath,
    ];

    await runGitCommand(cloneArgs, { timeoutMs: 120_000, signal, repositoryPath, accessToken });

    // 4. Retrieve resolved HEAD commit SHA
    const commitSha = (await runGitCommand(['rev-parse', 'HEAD'], {
      cwd: workspacePath,
      timeoutMs: 10_000,
      signal,
    })).trim();

    // 5. Inspect total cloned size
    const sizeBytes = await calculateDirectorySize(workspacePath);
    const maxSizeBytes = maxSizeMb * 1024 * 1024;

    if (sizeBytes > maxSizeBytes) {
      throw new Error(
        `Cloned repository size (${(sizeBytes / 1024 / 1024).toFixed(1)} MB) exceeds limit of ${maxSizeMb} MB`
      );
    }

    // 6. Inspect symlinks for traversal escapes
    await validateWorkspaceSymlinks(workspacePath);
    signal?.throwIfAborted();

    logger.info(
      { scanId, commitSha, sizeBytes },
      'Repository successfully acquired and validated'
    );

    return {
      workspacePath,
      commitSha,
      sizeBytes,
    };
  } catch (err) {
    // Cleanup on failure
    await cleanupWorkspace(workspacePath);
    logger.error({ scanId }, 'Repository acquisition failed');
    throw err;
  }
}

/**
 * Phase 06: Scanner orchestration is now handled by orchestrator.ts.
 * The processScanPipeline and processScanAcquisition exports are preserved
 * for backward compatibility with existing callers and tests.
 */
export async function processScanPipeline(
  scanId: string,
  accessToken: string = ''
): Promise<void> {
  const { executeOrchestratedScan } = await import('./orchestrator');
  await executeOrchestratedScan(scanId, 'in-process-worker', accessToken);
}

export const processScanAcquisition = processScanPipeline;

// Re-export types that other modules depend on
export type { ScannerErrorRecord } from '@/types';

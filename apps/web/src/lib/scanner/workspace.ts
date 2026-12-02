import fs from 'fs/promises';
import path from 'path';
import os from 'os';
import { env } from '@/lib/env';
import { logger } from '@/lib/logger';

/**
 * Workspace Manager for SafeRepo.
 *
 * Responsibilities:
 * - Allocates isolated ephemeral directories for untrusted repository cloning.
 * - Enforces symlink validation so untrusted repos cannot escape workspace bounds.
 * - Safely sweeps and cleans up temporary workspaces.
 * - Provides recovery mechanisms for stale/orphaned workspaces.
 */

/**
 * Resolve base workspace root directory.
 */
export function getWorkspaceBaseDir(): string {
  if (env.SCAN_WORKSPACE_DIR) {
    return path.resolve(env.SCAN_WORKSPACE_DIR);
  }
  return path.join(os.tmpdir(), 'saferepo-workspaces');
}

/**
 * Allocate an isolated workspace directory for a specific scan.
 */
export async function createWorkspace(scanId: string): Promise<string> {
  const baseDir = getWorkspaceBaseDir();
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$/.test(scanId)) {
    throw new Error('Invalid scan workspace identifier');
  }
  await fs.mkdir(baseDir, { recursive: true, mode: 0o700 });
  const workspacePath = await fs.mkdtemp(path.join(baseDir, `${scanId}-`));
  // The scanner runs as UID 1000 and sees only this read-only volume subpath.
  await fs.chmod(workspacePath, 0o755);

  logger.debug({ scanId, workspacePath }, 'Created isolated scan workspace');
  return workspacePath;
}

const WORKSPACE_NAME = /^[a-zA-Z0-9][a-zA-Z0-9_-]*-[a-zA-Z0-9]{6}$/;
export const TRIVY_CACHE_MOUNT = '/saferepo-trivy-cache';
export const TRIVY_CACHE_FILE_LIMIT = 2 * 1024 * 1024 * 1024;

export function getTrivyCachePath(workspacePath: string): string {
  const baseDir = getWorkspaceBaseDir();
  const name = path.relative(baseDir, path.resolve(workspacePath));
  if (!WORKSPACE_NAME.test(name)) {
    throw new Error('Invalid workspace path for Trivy cache');
  }
  return path.join(baseDir, `${name}-trivy-cache`);
}

export function getTrivyScannerIdentity(): { uid: number; gid: number } {
  const workerUid = process.getuid?.();
  const workerGid = process.getgid?.();
  if (workerUid === undefined || workerGid === undefined) {
    throw new Error('Trivy cache requires a Linux worker');
  }
  // The worker owns the cache directory. Trivy shares only its group, so
  // it can update the database file without creating new disk-backed files.
  return { uid: workerUid === 1000 ? 1001 : 1000, gid: workerGid };
}

async function removeWorkspaceContents(workspacePath: string): Promise<void> {
  await fs.rm(getTrivyCachePath(workspacePath), { recursive: true, force: true });
  await fs.rm(workspacePath, { recursive: true, force: true });
}

/**
 * Safely delete an entire workspace directory.
 */
export async function cleanupWorkspace(workspacePath: string): Promise<void> {
  try {
    const baseDir = getWorkspaceBaseDir();
    const resolvedPath = path.resolve(workspacePath);

    const name = path.relative(baseDir, resolvedPath);
    if (!WORKSPACE_NAME.test(name)) {
      logger.error(
        { workspacePath, baseDir },
        'Attempted to delete directory outside workspace base path'
      );
      throw new Error('Unsafe workspace deletion attempt');
    }

    await removeWorkspaceContents(resolvedPath);
    logger.debug({ workspacePath: resolvedPath }, 'Cleaned up scan workspace');
  } catch (err) {
    logger.warn({ err, workspacePath }, 'Failed to cleanly remove workspace');
  }
}

/**
 * Deep symlink traversal auditor.
 *
 * Untrusted repositories may embed symlinks targeting arbitrary files outside
 * the workspace (e.g. symlink -> /etc/passwd or symlink -> ../../.env).
 * This inspects all files recursively. If any symlink target resolves outside
 * the workspace boundary, an error is thrown.
 */
export async function validateWorkspaceSymlinks(workspacePath: string): Promise<void> {
  const resolvedBase = await fs.realpath(workspacePath);

  function isWithinWorkspace(filePath: string): boolean {
    return filePath === resolvedBase || filePath.startsWith(resolvedBase + path.sep);
  }

  async function checkDir(currentDir: string): Promise<void> {
    const entries = await fs.readdir(currentDir, { withFileTypes: true });

    for (const entry of entries) {
      const fullPath = path.join(currentDir, entry.name);

      if (entry.isSymbolicLink()) {
        const target = await fs.readlink(fullPath);
        const lexicalTarget = path.resolve(path.dirname(fullPath), target);
        if (path.isAbsolute(target) || !isWithinWorkspace(lexicalTarget)) {
          throw new Error('Malicious symlink escape detected');
        }

        // A relative link can also escape via an intermediate symlink.
        try {
          if (!isWithinWorkspace(await fs.realpath(fullPath))) {
            throw new Error('Malicious symlink escape detected');
          }
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err;
        }
      } else if (entry.isDirectory()) {
        // Skip .git directory traversal for performance
        if (entry.name !== '.git') {
          await checkDir(fullPath);
        }
      }
    }
  }

  await checkDir(resolvedBase);
}

/**
 * Sweeps and cleans up stale orphaned workspaces (e.g. left behind by crashes).
 * Workspaces older than maxAgeMs are removed.
 */
export async function cleanupOrphanedWorkspaces(maxAgeMs = 3_600_000): Promise<number> {
  const baseDir = getWorkspaceBaseDir();
  let cleanedCount = 0;

  try {
    const exists = await fs
      .access(baseDir)
      .then(() => true)
      .catch(() => false);

    if (!exists) return 0;

    const entries = await fs.readdir(baseDir, { withFileTypes: true });
    const now = Date.now();

    for (const entry of entries) {
      if (entry.isDirectory() && /^[a-f0-9]{24}-[a-zA-Z0-9]{6}$/.test(entry.name)) {
        const dirPath = path.join(baseDir, entry.name);
        try {
          const stats = await fs.stat(dirPath);
          if (now - Math.floor(stats.mtimeMs) >= maxAgeMs) {
            await removeWorkspaceContents(dirPath);
            cleanedCount++;
            logger.info({ dirPath }, 'Cleaned orphaned workspace');
          }
        } catch {
          // ignore individual folder errors
        }
      }
    }
  } catch (err) {
    logger.warn({ err }, 'Error during orphaned workspace sweep');
  }

  return cleanedCount;
}

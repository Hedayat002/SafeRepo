import { describe, it, expect, afterEach } from 'vitest';
import fs from 'fs/promises';
import path from 'path';
import os from 'os';
import {
  createWorkspace,
  getWorkspaceBaseDir,
  getTrivyCachePath,
  cleanupWorkspace,
  validateWorkspaceSymlinks,
  cleanupOrphanedWorkspaces,
} from '@/lib/scanner/workspace';

describe('Workspace Manager', () => {
  const testScanId = `test-scan-${Date.now()}`;
  let createdPath: string | null = null;

  afterEach(async () => {
    if (createdPath) {
      await cleanupWorkspace(createdPath);
      createdPath = null;
    }
  });

  it('should create an isolated workspace directory', async () => {
    createdPath = await createWorkspace(testScanId);
    expect(createdPath).toBeDefined();

    const stats = await fs.stat(createdPath);
    expect(stats.isDirectory()).toBe(true);
  });

  it('should clean up the workspace directory safely', async () => {
    createdPath = await createWorkspace(testScanId);
    await cleanupWorkspace(createdPath);

    await expect(fs.access(createdPath)).rejects.toThrow();
    createdPath = null;
  });

  it('should pass symlink validation when symlinks resolve within workspace', async () => {
    createdPath = await createWorkspace(testScanId);

    const targetFile = path.join(createdPath, 'target.txt');
    await fs.writeFile(targetFile, 'hello safe content');

    const linkPath = path.join(createdPath, 'symlink.txt');
    try {
      await fs.symlink('target.txt', linkPath);
      await expect(validateWorkspaceSymlinks(createdPath)).resolves.not.toThrow();
    } catch (e: unknown) {
      // Windows unprivileged symlink creation may throw EPERM; if so, test is skipped gracefully
      if ((e as { code?: string }).code === 'EPERM') return;
      throw e;
    }
  });

  it('should detect malicious symlink escape and throw an error', async () => {
    createdPath = await createWorkspace(testScanId);

    // External target outside the workspace
    const externalTarget = os.tmpdir();
    const maliciousLink = path.join(createdPath, 'escape-link');

    try {
      await fs.symlink(externalTarget, maliciousLink, 'dir');
      await expect(validateWorkspaceSymlinks(createdPath)).rejects.toThrow(
        /Malicious symlink escape detected/
      );
    } catch (e: unknown) {
      if ((e as { code?: string }).code === 'EPERM') return;
      throw e;
    }
  });

  it('rejects invalid workspace identifiers', async () => {
    await expect(createWorkspace('../sibling')).rejects.toThrow('Invalid scan workspace identifier');
  });

  it('keeps parallel attempts in separate directories and refuses to delete the workspace root', async () => {
    createdPath = await createWorkspace(testScanId);
    const secondPath = await createWorkspace(testScanId);
    try {
      expect(secondPath).not.toEqual(createdPath);
      await cleanupWorkspace(getWorkspaceBaseDir());
      await expect(fs.access(createdPath)).resolves.toBeUndefined();
      await expect(fs.access(secondPath)).resolves.toBeUndefined();
    } finally {
      await cleanupWorkspace(secondPath);
    }
  });

  it('rejects a broken symlink that points outside the workspace', async () => {
    createdPath = await createWorkspace(testScanId);
    await fs.symlink('../missing-file', path.join(createdPath, 'broken-link'));
    await expect(validateWorkspaceSymlinks(createdPath)).rejects.toThrow('Malicious symlink escape');
  });

  it('should cleanup orphaned workspaces older than max age', async () => {
    const orphanId = 'abcdef0123456789abcdef01';
    const orphanPath = await createWorkspace(orphanId);
    const cachePath = getTrivyCachePath(orphanPath);
    await fs.mkdir(cachePath);
    const past = new Date(Date.now() - 5000);
    await fs.utimes(orphanPath, past, past);

    const cleaned = await cleanupOrphanedWorkspaces(1000);
    expect(cleaned).toBeGreaterThanOrEqual(1);

    await expect(fs.access(orphanPath)).rejects.toThrow();
    await expect(fs.access(cachePath)).rejects.toThrow();
  });
});

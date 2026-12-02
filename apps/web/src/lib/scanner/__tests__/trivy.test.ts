import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import fs from 'fs/promises';
import path from 'path';
import os from 'os';
import {
  executeTrivyScan,
  validateTrivyDb,
  mapTrivySeverity,
  resolveCanonicalVulnerabilityId,
  normalizeTrivyTargetPath,
  validateAndNormalizeTrivyTargetPath,
  parseTrivyJsonOutput,
} from '../trivy';
import * as runnerModule from '../runner';
import { buildStage1DockerArgs, ScannerTimeoutError, OutputSizeExceededError } from '../runner';
import {
  cleanupWorkspace,
  createWorkspace,
  getTrivyCachePath,
  getTrivyScannerIdentity,
  TRIVY_CACHE_FILE_LIMIT,
  TRIVY_CACHE_MOUNT,
} from '../workspace';

describe('Trivy Stage 1 Scanner Integration', () => {
  let tempDbDir: string;
  let workspacePath: string;

  beforeEach(async () => {
    vi.restoreAllMocks();
    tempDbDir = await fs.mkdtemp(path.join(os.tmpdir(), 'saferepo-trivy-db-'));
    workspacePath = await createWorkspace('trivy-test');
  });

  afterEach(async () => {
    await cleanupWorkspace(workspacePath);
    try {
      await fs.rm(tempDbDir, { recursive: true, force: true });
    } catch {
      // Ignore cleanup error
    }
  });

  /**
   * Helper to populate a fully valid Trivy offline database (both trivy.db and metadata.json).
   */
  async function createValidTrivyDb(dir: string): Promise<void> {
    await fs.writeFile(path.join(dir, 'trivy.db'), 'binary bbolt database content');
    await fs.writeFile(
      path.join(dir, 'metadata.json'),
      JSON.stringify({
        Version: 2,
        UpdatedAt: new Date(Date.now() - 60_000).toISOString(),
        NextUpdate: new Date(Date.now() + 60_000).toISOString(),
      })
    );
  }

  describe('Database State Machine (validateTrivyDb)', () => {
    it('returns valid: false when dbPath is undefined or empty', async () => {
      const result1 = await validateTrivyDb(undefined);
      expect(result1.valid).toBe(false);
      expect(result1.reason).toContain('Trivy offline vulnerability database not found at TRIVY_DB_PATH');

      const result2 = await validateTrivyDb('   ');
      expect(result2.valid).toBe(false);
      expect(result2.reason).toContain('Trivy offline vulnerability database not found at TRIVY_DB_PATH');
    });

    it('returns valid: false when dbPath directory does not exist', async () => {
      const nonExistent = path.join(tempDbDir, 'does-not-exist');
      const result = await validateTrivyDb(nonExistent);
      expect(result.valid).toBe(false);
      expect(result.reason).toContain('Trivy offline vulnerability database not found at TRIVY_DB_PATH');
    });

    it('returns valid: false when dbPath is a file rather than a directory', async () => {
      const filePath = path.join(tempDbDir, 'some-file.txt');
      await fs.writeFile(filePath, 'not a dir');
      const result = await validateTrivyDb(filePath);
      expect(result.valid).toBe(false);
      expect(result.reason).toContain('Trivy offline vulnerability database not found at TRIVY_DB_PATH');
    });

    it('returns valid: false when directory exists but contains no database files', async () => {
      // Empty directory
      const result = await validateTrivyDb(tempDbDir);
      expect(result.valid).toBe(false);
      expect(result.reason).toContain('trivy.db');
    });

    it('returns valid: false when directory contains only trivy.db but is missing metadata.json', async () => {
      await fs.writeFile(path.join(tempDbDir, 'trivy.db'), 'fake db binary');
      const result = await validateTrivyDb(tempDbDir);
      expect(result.valid).toBe(false);
      expect(result.reason).toContain('metadata.json');
    });

    it('returns valid: false when directory contains only metadata.json but is missing trivy.db', async () => {
      await fs.writeFile(path.join(tempDbDir, 'metadata.json'), JSON.stringify({ Version: 2 }));
      const result = await validateTrivyDb(tempDbDir);
      expect(result.valid).toBe(false);
      expect(result.reason).toContain('trivy.db');
    });

    it('returns valid: false when trivy.db is an empty 0-byte file', async () => {
      await fs.writeFile(path.join(tempDbDir, 'trivy.db'), '');
      await fs.writeFile(path.join(tempDbDir, 'metadata.json'), JSON.stringify({ Version: 2 }));
      const result = await validateTrivyDb(tempDbDir);
      expect(result.valid).toBe(false);
      expect(result.reason).toContain('trivy.db');
    });

    it('returns valid: false when metadata.json contains invalid JSON', async () => {
      await fs.writeFile(path.join(tempDbDir, 'trivy.db'), 'fake db binary');
      await fs.writeFile(path.join(tempDbDir, 'metadata.json'), 'not valid json');
      const result = await validateTrivyDb(tempDbDir);
      expect(result.valid).toBe(false);
      expect(result.reason).toContain('metadata.json');
    });

    it('returns valid: false when metadata.json has non-positive Version', async () => {
      await fs.writeFile(path.join(tempDbDir, 'trivy.db'), 'fake db binary');
      await fs.writeFile(path.join(tempDbDir, 'metadata.json'), JSON.stringify({ Version: 0 }));
      const result = await validateTrivyDb(tempDbDir);
      expect(result.valid).toBe(false);
      expect(result.reason).toContain('metadata.json');
    });

    it('returns valid: true when directory contains both valid trivy.db and valid metadata.json', async () => {
      await createValidTrivyDb(tempDbDir);
      const result = await validateTrivyDb(tempDbDir);
      expect(result.valid).toBe(true);
      expect(result.reason).toBeUndefined();
    });

    it('rejects a stale offline database before Docker starts', async () => {
      await createValidTrivyDb(tempDbDir);
      await fs.writeFile(path.join(tempDbDir, 'metadata.json'), JSON.stringify({
        Version: 2,
        UpdatedAt: new Date(Date.now() - 72 * 60 * 60_000).toISOString(),
        NextUpdate: new Date(Date.now() - 60_000).toISOString(),
      }));
      expect(await validateTrivyDb(tempDbDir)).toEqual({
        valid: false,
        reason: 'Trivy offline vulnerability database is stale or has invalid timestamps',
      });
    });

    it('returns valid: false when directory is unreadable', async () => {
      vi.spyOn(fs, 'access').mockRejectedValueOnce(new Error('EACCES: permission denied'));
      await createValidTrivyDb(tempDbDir);
      const result = await validateTrivyDb(tempDbDir);
      expect(result.valid).toBe(false);
      expect(result.reason).toContain('Trivy offline vulnerability database not found at TRIVY_DB_PATH');
    });
  });

  describe('Stage 1 Hardened Docker CLI Construction for Trivy', () => {
    it('mounts only the repository read-only and a dedicated bounded database cache', () => {
      const workspaceVolume = 'scanner_workspaces';
      const { uid, gid } = getTrivyScannerIdentity();
      const args = buildStage1DockerArgs({
        containerName: 'saferepo-scan-123-trivy',
        workspacePath,
        workspaceVolume,
        image: 'aquasec/trivy:0.59.1',
        memoryLimit: '1024m',
        commandArgs: ['fs', '--offline-scan', '--skip-db-update', '/src'],
        trivyCache: true,
      });

      expect(args).toEqual(expect.arrayContaining([
        '--rm', '--network=none', '--read-only', '--cap-drop=ALL',
        '--security-opt=no-new-privileges', `${uid}:${gid}`, '1024m', '--pids-limit=256',
        `type=volume,src=${workspaceVolume},dst=/src,volume-subpath=${path.basename(workspacePath)},volume-nocopy,readonly`,
        `type=volume,src=${workspaceVolume},dst=${TRIVY_CACHE_MOUNT},volume-subpath=${path.basename(getTrivyCachePath(workspacePath))},volume-nocopy`,
        `fsize=${TRIVY_CACHE_FILE_LIMIT}:${TRIVY_CACHE_FILE_LIMIT}`,
      ]));
      expect(args.join(' ')).not.toContain(tempDbDir);
      expect(uid).not.toBe(process.getuid?.());
    });

    it('preserves Semgrep compatibility when homeTmpfs and extraMounts are omitted', () => {
      const args = buildStage1DockerArgs({
        containerName: 'saferepo-scan-semgrep',
        workspacePath,
        image: 'semgrep/semgrep:1.100.0',
        memoryLimit: '512m',
        commandArgs: ['semgrep', 'scan'],
      });

      expect(args).toContain('/home/semgrep:rw,noexec,nosuid,nodev,size=32m,uid=1000,gid=1000');
      expect(args).toContain('XDG_CACHE_HOME=/tmp/cache');
      expect(args).toContain('SEMGREP_SETTINGS_FILE=/tmp/settings.yaml');
    });
  });

  describe('executeTrivyScan Execution Flow', () => {
    it('returns typed unavailable result when DB is missing without spawning Docker', async () => {
      const runDockerSpy = vi.spyOn(runnerModule, 'runDockerScanner');

      const result = await executeTrivyScan({
        scanId: 'scan-test-unavail',
        userId: 'user-123',
        workspacePath,
        trivyDbPath: path.join(tempDbDir, 'missing-db'),
      });

      expect(result.status).toBe('unavailable');
      if (result.status === 'unavailable') {
        expect(result.scanner).toBe('trivy');
        expect(result.reason).toContain('Trivy offline vulnerability database not found at TRIVY_DB_PATH');
      }

      // Docker MUST NOT be spawned
      expect(runDockerSpy).not.toHaveBeenCalled();
    });

    it('executes Trivy and parses findings when DB is valid and runner succeeds', async () => {
      await createValidTrivyDb(tempDbDir);

      const mockTrivyJson = JSON.stringify({
        SchemaVersion: 2,
        Results: [
          {
            Target: 'package-lock.json',
            Class: 'lang-pkgs',
            Type: 'npm',
            Vulnerabilities: [
              {
                VulnerabilityID: 'CVE-2021-23337',
                PkgName: 'lodash',
                InstalledVersion: '4.17.20',
                FixedVersion: '4.17.21',
                Severity: 'HIGH',
                Title: 'Command Injection in lodash',
                Description: 'This affects versions of lodash prior to 4.17.21',
                Aliases: ['GHSA-35jh-r3h4-6jhm', 'CVE-2021-23337'],
              },
            ],
          },
        ],
      });

      vi.spyOn(runnerModule, 'runDockerScanner').mockResolvedValueOnce({
        stdout: mockTrivyJson,
        stderr: '',
        exitCode: 0,
        durationMs: 1200,
      });

      const result = await executeTrivyScan({
        scanId: 'scan-test-success',
        userId: 'user-123',
        workspacePath,
        trivyDbPath: tempDbDir,
      });

      expect(result.status).toBe('success');
      if (result.status === 'success') {
        expect(result.scanner).toBe('trivy');
        expect(result.rawMatchesCount).toBe(1);
        expect(result.durationMs).toBe(1200);

        const finding = result.findings[0]!;
        expect(finding.canonicalId).toBe('CVE-2021-23337');
        expect(finding.package).toBe('lodash');
        expect(finding.packageVersion).toBe('4.17.20');
        expect(finding.fixedVersion).toBe('4.17.21');
        expect(finding.severity).toBe('high');
        expect(finding.target).toBe('package-lock.json');
        expect(finding.remediation).toBe('Upgrade lodash to 4.17.21');
        expect(finding.aliases).toContain('CVE-2021-23337');
        expect(finding.aliases).toContain('GHSA-35jh-r3h4-6jhm');
      }
    });

    it('returns failed result when Trivy exits with non-zero code', async () => {
      await createValidTrivyDb(tempDbDir);

      vi.spyOn(runnerModule, 'runDockerScanner').mockResolvedValueOnce({
        stdout: '',
        stderr: 'Fatal: DB corrupted',
        exitCode: 2,
        durationMs: 400,
      });

      const result = await executeTrivyScan({
        scanId: 'scan-test-fail-code',
        userId: 'user-123',
        workspacePath,
        trivyDbPath: tempDbDir,
      });

      expect(result.status).toBe('failed');
      if (result.status === 'failed') {
        expect(result.scanner).toBe('trivy');
        expect(result.error).toContain('Trivy exited with non-zero exit code 2');
        expect(result.error).not.toContain('Fatal: DB corrupted');
      }
    });

    it('returns failed result when Trivy times out (ScannerTimeoutError)', async () => {
      await createValidTrivyDb(tempDbDir);

      vi.spyOn(runnerModule, 'runDockerScanner').mockRejectedValueOnce(
        new ScannerTimeoutError('Trivy container timed out after 180000ms')
      );

      const result = await executeTrivyScan({
        scanId: 'scan-test-timeout',
        userId: 'user-123',
        workspacePath,
        trivyDbPath: tempDbDir,
        timeoutMs: 180_000,
      });

      expect(result.status).toBe('failed');
      if (result.status === 'failed') {
        expect(result.scanner).toBe('trivy');
        expect(result.error).toContain('Trivy scan timed out after 180000ms');
      }
    });

    it('returns failed result when Trivy stdout exceeds buffer limit (OutputSizeExceededError)', async () => {
      await createValidTrivyDb(tempDbDir);

      vi.spyOn(runnerModule, 'runDockerScanner').mockRejectedValueOnce(
        new OutputSizeExceededError('Scanner stdout exceeded maximum buffer limit')
      );

      const result = await executeTrivyScan({
        scanId: 'scan-test-size-exceeded',
        userId: 'user-123',
        workspacePath,
        trivyDbPath: tempDbDir,
      });

      expect(result.status).toBe('failed');
      if (result.status === 'failed') {
        expect(result.scanner).toBe('trivy');
        expect(result.error).toContain('Scanner stdout exceeded maximum buffer limit');
      }
    });

    it('returns failed result when Docker runner encounters unexpected spawn failure', async () => {
      await createValidTrivyDb(tempDbDir);

      vi.spyOn(runnerModule, 'runDockerScanner').mockRejectedValueOnce(
        new Error('docker: daemon is not running')
      );

      const result = await executeTrivyScan({
        scanId: 'scan-test-spawn-fail',
        userId: 'user-123',
        workspacePath,
        trivyDbPath: tempDbDir,
      });

      expect(result.status).toBe('failed');
      if (result.status === 'failed') {
        expect(result.scanner).toBe('trivy');
        expect(result.error).toBe('Trivy scanner failed to execute or returned an invalid report');
      }
    });

    it('returns failed result when Trivy stdout is malformed JSON', async () => {
      await createValidTrivyDb(tempDbDir);

      vi.spyOn(runnerModule, 'runDockerScanner').mockResolvedValueOnce({
        stdout: '{ malformed json ...',
        stderr: '',
        exitCode: 0,
        durationMs: 600,
      });

      const result = await executeTrivyScan({
        scanId: 'scan-test-bad-json',
        userId: 'user-123',
        workspacePath,
        trivyDbPath: tempDbDir,
      });

      expect(result.status).toBe('failed');
      if (result.status === 'failed') {
        expect(result.scanner).toBe('trivy');
        expect(result.error).toBe('Trivy scanner failed to execute or returned an invalid report');
      }
    });
  });

  describe('Helpers & Data Normalization', () => {
    describe('mapTrivySeverity', () => {
      it('maps all Trivy severities to SafeRepo standard 5-level severity', () => {
        expect(mapTrivySeverity('CRITICAL')).toBe('critical');
        expect(mapTrivySeverity('HIGH')).toBe('high');
        expect(mapTrivySeverity('MEDIUM')).toBe('medium');
        expect(mapTrivySeverity('LOW')).toBe('low');
        expect(mapTrivySeverity('UNKNOWN')).toBe('info');
        expect(mapTrivySeverity('INFO')).toBe('info');
        expect(mapTrivySeverity(undefined)).toBe('medium');
        expect(mapTrivySeverity('CUSTOM')).toBe('medium');
      });
    });

    describe('resolveCanonicalVulnerabilityId', () => {
      it('prioritizes CVE ID from aliases over GHSA ID', () => {
        const canonical = resolveCanonicalVulnerabilityId('GHSA-35jh-r3h4-6jhm', [
          'CVE-2021-23337',
        ]);
        expect(canonical).toBe('CVE-2021-23337');
      });

      it('retains primary CVE ID if already a CVE', () => {
        const canonical = resolveCanonicalVulnerabilityId('CVE-2023-1234', ['GHSA-abcd-1234']);
        expect(canonical).toBe('CVE-2023-1234');
      });

      it('falls back to primary ID if no CVE alias exists', () => {
        const canonical = resolveCanonicalVulnerabilityId('GHSA-35jh-r3h4-6jhm', ['OSV-2021-123']);
        expect(canonical).toBe('GHSA-35JH-R3H4-6JHM');
      });
    });

    describe('validateAndNormalizeTrivyTargetPath', () => {
      it('accepts valid manifest paths within /src mount', () => {
        expect(validateAndNormalizeTrivyTargetPath('/src/package-lock.json')).toBe('package-lock.json');
        expect(validateAndNormalizeTrivyTargetPath('package-lock.json')).toBe('package-lock.json');
        expect(validateAndNormalizeTrivyTargetPath('/src/apps/web/package-lock.json')).toBe(
          'apps/web/package-lock.json'
        );
        expect(validateAndNormalizeTrivyTargetPath('apps/web/package-lock.json')).toBe(
          'apps/web/package-lock.json'
        );
      });

      it('strictly REJECTS path traversal attempts and absolute external paths', () => {
        expect(validateAndNormalizeTrivyTargetPath('../../etc/passwd')).toBeNull();
        expect(validateAndNormalizeTrivyTargetPath('../../../etc/passwd')).toBeNull();
        expect(validateAndNormalizeTrivyTargetPath('/etc/shadow')).toBeNull();
        expect(validateAndNormalizeTrivyTargetPath('/src/../../etc/passwd')).toBeNull();
        expect(validateAndNormalizeTrivyTargetPath('/src/apps/../../etc/passwd')).toBeNull();
        expect(validateAndNormalizeTrivyTargetPath('C:\\Windows\\System32')).toBeNull();
        expect(validateAndNormalizeTrivyTargetPath('/src')).toBeNull();
        expect(validateAndNormalizeTrivyTargetPath('/src/..')).toBeNull();
      });

      it('rejects empty or undefined target strings', () => {
        expect(validateAndNormalizeTrivyTargetPath(undefined)).toBeNull();
        expect(validateAndNormalizeTrivyTargetPath('')).toBeNull();
        expect(validateAndNormalizeTrivyTargetPath('   ')).toBeNull();
      });

      it('ensures normalizeTrivyTargetPath alias exhibits identical rejection behavior', () => {
        expect(normalizeTrivyTargetPath('/src/package-lock.json')).toBe('package-lock.json');
        expect(normalizeTrivyTargetPath('../../etc/passwd')).toBeNull();
        expect(normalizeTrivyTargetPath('/etc/shadow')).toBeNull();
      });
    });

    describe('parseTrivyJsonOutput', () => {
      it('parses valid results', () => {
        const output = JSON.stringify({
          SchemaVersion: 2,
          Results: [
            {
              Target: '/src/package-lock.json',
              Vulnerabilities: [
                {
                  VulnerabilityID: 'GHSA-1234',
                  PkgName: 'axios',
                  InstalledVersion: '0.21.1',
                  FixedVersion: '0.21.2',
                  Severity: 'CRITICAL',
                  Title: 'SSRF in axios',
                  Aliases: ['CVE-2020-28168'],
                },
              ],
            },
            {
              Target: '/src/requirements.txt',
              Vulnerabilities: [
                {
                  VulnerabilityID: 'CVE-2023-9999',
                  PkgName: 'cryptography',
                  InstalledVersion: '3.4.7',
                  Severity: 'MEDIUM',
                },
              ],
            },
          ],
        });

        const findings = parseTrivyJsonOutput(output, '/workspace');
        // Only the 2 valid targets (/src/package-lock.json and /src/requirements.txt) should produce findings
        expect(findings).toHaveLength(2);

        // First finding
        expect(findings[0]!.package).toBe('axios');
        expect(findings[0]!.canonicalId).toBe('CVE-2020-28168');
        expect(findings[0]!.severity).toBe('critical');
        expect(findings[0]!.target).toBe('package-lock.json');
        expect(findings[0]!.fixedVersion).toBe('0.21.2');
        expect(findings[0]!.remediation).toBe('Upgrade axios to 0.21.2');

        // Second finding
        expect(findings[1]!.package).toBe('cryptography');
        expect(findings[1]!.canonicalId).toBe('CVE-2023-9999');
        expect(findings[1]!.target).toBe('requirements.txt');
        expect(findings[1]!.fixedVersion).toBeUndefined();
        expect(findings[1]!.remediation).toBe('No fixed version available for CVE-2023-9999');

      });

      it.each(['../../outside.txt', '/outside.txt'])('rejects a report with out-of-workspace target %s', (Target) => {
        const report = JSON.stringify({ SchemaVersion: 2, Results: [{ Target }] });
        expect(() => parseTrivyJsonOutput(report, '/workspace')).toThrow('target outside the workspace');
      });

      it('accepts a versioned report with omitted results and rejects missing report schema', () => {
        expect(parseTrivyJsonOutput('{"SchemaVersion":2,"Results":[]}', '/workspace')).toEqual([]);
        expect(parseTrivyJsonOutput('{"SchemaVersion":2}', '/workspace')).toEqual([]);
        expect(() => parseTrivyJsonOutput('{}', '/workspace')).toThrow('invalid scan report');
      });
    });

    describe('Runner Configuration & Security Flags Enforcement', () => {
      it('invokes runDockerScanner with exact non-root and Stage 1 parameters', async () => {
        await createValidTrivyDb(tempDbDir);

        const snapshotPath = getTrivyCachePath(workspacePath);
        const spy = vi.spyOn(runnerModule, 'runDockerScanner').mockImplementationOnce(async () => {
          const database = path.join(snapshotPath, 'db', 'trivy.db');
          const metadata = path.join(snapshotPath, 'db', 'metadata.json');
          expect(await fs.readFile(database, 'utf-8')).toBe('binary bbolt database content');
          expect((await fs.stat(database)).mode & 0o777).toBe(0o660);
          expect((await fs.stat(metadata)).mode & 0o777).toBe(0o444);
          expect((await fs.stat(path.dirname(database))).mode & 0o022).toBe(0);
          return {
            stdout: '{"SchemaVersion":2,"Results":[]}',
            stderr: '',
            exitCode: 0,
            durationMs: 500,
          };
        });

        const result = await executeTrivyScan({
          scanId: 'scan-exact-opts',
          userId: 'user-exact',
          workspacePath,
          trivyDbPath: tempDbDir,
          image: 'aquasec/trivy:0.59.1',
          timeoutMs: 180_000,
          memoryLimit: '512m',
        });

        expect(result.status).toBe('success');
        await expect(fs.access(snapshotPath)).rejects.toThrow();
        expect(await fs.readFile(path.join(tempDbDir, 'trivy.db'), 'utf-8')).toBe('binary bbolt database content');

        expect(spy).toHaveBeenCalledWith(
          expect.objectContaining({
            scanId: 'scan-exact-opts',
            scannerName: 'trivy',
            workspacePath,
            image: 'aquasec/trivy:0.59.1',
            timeoutMs: 180_000,
            memoryLimit: '512m',
            homeTmpfs: expect.stringContaining('/home/scanner:rw,noexec,nosuid,nodev,size=32m'),
            extraEnv: {
              HOME: '/home/scanner',
              TRIVY_CACHE_DIR: TRIVY_CACHE_MOUNT,
            },
            entrypoint: '/bin/sh',
            trivyCache: true,
            commandArgs: expect.arrayContaining([
              '--cache-backend', 'memory',
              '--offline-scan',
              '--skip-db-update',
              '--skip-java-db-update',
              '/src',
            ]),
          })
        );
      });
    });
  });
});

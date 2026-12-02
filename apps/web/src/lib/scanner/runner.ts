import { spawn } from 'child_process';
import path from 'path';
import {
  getTrivyCachePath,
  getTrivyScannerIdentity,
  getWorkspaceBaseDir,
  TRIVY_CACHE_FILE_LIMIT,
  TRIVY_CACHE_MOUNT,
} from './workspace';
import { env } from '@/lib/env';
import { logger } from '@/lib/logger';
import { AppError } from '@/lib/errors';

/**
 * Custom error thrown when scanner exceeds execution time limit.
 */
export class ScannerTimeoutError extends AppError {
  constructor(message = 'Scanner execution timed out') {
    super(message, {
      code: 'SCAN_TIMEOUT',
      statusCode: 408,
    });
    this.name = 'ScannerTimeoutError';
  }
}

/**
 * Custom error thrown when scanner output exceeds maximum byte limit.
 */
export class OutputSizeExceededError extends AppError {
  constructor(message = 'Scanner stdout exceeded maximum buffer limit') {
    super(message, {
      code: 'OUTPUT_SIZE_EXCEEDED',
      statusCode: 413,
    });
    this.name = 'OutputSizeExceededError';
  }
}

export interface DockerVolumeMount {
  source: string;
  target: string;
  type?: 'bind' | 'volume';
  readonly?: true;
}

export interface RunDockerScannerOptions {
  scanId: string;
  scannerName: string;
  workspacePath: string;
  rulesPath?: string;
  image?: string;
  commandArgs?: string[];
  timeoutMs?: number;
  signal?: AbortSignal;
  entrypoint?: string;
  memoryLimit?: string;
  maxStdoutBytes?: number;
  homeTmpfs?: string;
  extraEnv?: Record<string, string>;
  extraMounts?: DockerVolumeMount[];
  trivyCache?: boolean;
}

export interface RunDockerScannerResult {
  stdout: string;
  stderr: string;
  exitCode: number;
  durationMs: number;
}

function dockerCliEnv(): NodeJS.ProcessEnv {
  const { PATH, HOME, DOCKER_HOST, DOCKER_CONTEXT, DOCKER_CONFIG, DOCKER_TLS_VERIFY, DOCKER_CERT_PATH } = process.env;
  return { NODE_ENV: 'production', PATH, HOME, DOCKER_HOST, DOCKER_CONTEXT, DOCKER_CONFIG, DOCKER_TLS_VERIFY, DOCKER_CERT_PATH };
}

function validateMountValue(value: string): string {
  if (/[,"\r\n]/.test(value)) throw new Error('Invalid scanner mount path');
  return value;
}

function validateVolumeName(name: string): string {
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_.-]+$/.test(name)) {
    throw new Error('Invalid scanner volume name');
  }
  return name;
}

/**
 * Forcefully terminates a running Docker container by name.
 */
export async function killDockerContainer(containerName: string): Promise<void> {
  return new Promise((resolve) => {
    logger.warn({ containerName }, 'Issuing docker kill to container');
    const killProcess = spawn('docker', ['kill', containerName], {
      shell: false,
      env: dockerCliEnv(),
      stdio: 'ignore',
    });

    const timer = setTimeout(() => {
      killProcess.kill('SIGKILL');
      logger.warn({ containerName }, 'Docker kill exceeded the cleanup deadline');
      resolve();
    }, 3000);
    timer.unref();

    function finish() {
      clearTimeout(timer);
      resolve();
    }

    killProcess.once('close', (code) => {
      if (code !== 0) logger.warn({ containerName, code }, 'Docker kill did not complete');
      finish();
    });

    killProcess.once('error', () => {
      logger.warn({ containerName }, 'Failed to issue docker kill');
      finish();
    });
  });
}

/**
 * Builds deterministic, hardened Stage 1 Docker CLI arguments.
 */
export function buildStage1DockerArgs(options: {
  containerName: string;
  workspacePath: string;
  rulesPath?: string;
  image: string;
  memoryLimit: string;
  commandArgs: string[];
  entrypoint?: string;
  workspaceVolume?: string;
  homeTmpfs?: string;
  extraEnv?: Record<string, string>;
  extraMounts?: DockerVolumeMount[];
  trivyCache?: boolean;
}): string[] {
  const {
    containerName,
    workspacePath,
    rulesPath,
    image,
    memoryLimit,
    commandArgs,
    entrypoint,
    workspaceVolume,
    homeTmpfs,
    extraEnv,
    extraMounts,
    trivyCache,
  } = options;

  // Resolve absolute paths
  const resolvedWorkspace = path.resolve(workspacePath);

  const args: string[] = [
    'run',
    '--rm',
    '--pull=never',
    '--log-driver=none',
    '--name', containerName,
    '--network=none',
    '--read-only',
    '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=64m',
  ];

  // User home tmpfs
  if (homeTmpfs) {
    args.push('--tmpfs', homeTmpfs);
  } else {
    // Default Semgrep home tmpfs
    args.push('--tmpfs', '/home/semgrep:rw,noexec,nosuid,nodev,size=32m,uid=1000,gid=1000');
  }

  const { uid, gid } = trivyCache ? getTrivyScannerIdentity() : { uid: 1000, gid: 1000 };
  args.push(
    '--security-opt=no-new-privileges',
    '--cap-drop=ALL',
    '--user', `${uid}:${gid}`,
    '--cpus=1',
    '--memory', memoryLimit,
    '--pids-limit=256'
  );

  // Environment variables
  if (extraEnv) {
    for (const [key, val] of Object.entries(extraEnv)) {
      args.push('-e', `${key}=${val}`);
    }
  } else {
    // Default Semgrep environment
    args.push(
      '-e', 'XDG_CACHE_HOME=/tmp/cache',
      '-e', 'SEMGREP_SETTINGS_FILE=/tmp/settings.yaml'
    );
  }

  if (workspaceVolume) {
    const subpath = path.relative(getWorkspaceBaseDir(), resolvedWorkspace);
    if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]*$/.test(subpath)) {
      throw new Error('Scanner workspace must be a direct child of the shared volume root');
    }
    args.push(
      '--mount',
      `type=volume,src=${validateVolumeName(workspaceVolume)},dst=/src,volume-subpath=${subpath},volume-nocopy,readonly`
    );
  } else {
    args.push('--mount', `type=bind,src=${validateMountValue(resolvedWorkspace)},dst=/src,readonly`);
  }

  if (rulesPath) {
    const resolvedRules = validateMountValue(path.resolve(rulesPath));
    args.push('--mount', `type=bind,src=${resolvedRules},dst=/rules,readonly`);
  }

  for (const mount of extraMounts ?? []) {
    const type = mount.type ?? 'bind';
    const source = type === 'bind'
      ? validateMountValue(path.resolve(mount.source))
      : validateVolumeName(mount.source);
    const volumeOptions = type === 'volume' ? ',volume-nocopy' : '';
    args.push('--mount', `type=${type},src=${source},dst=${validateMountValue(mount.target)}${volumeOptions},readonly`);
  }

  if (trivyCache) {
    const cachePath = getTrivyCachePath(resolvedWorkspace);
    const cacheMount = workspaceVolume
      ? `type=volume,src=${validateVolumeName(workspaceVolume)},dst=${TRIVY_CACHE_MOUNT},volume-subpath=${path.basename(cachePath)},volume-nocopy`
      : `type=bind,src=${validateMountValue(cachePath)},dst=${TRIVY_CACHE_MOUNT}`;
    args.push('--mount', cacheMount);
    args.push('--ulimit', `fsize=${TRIVY_CACHE_FILE_LIMIT}:${TRIVY_CACHE_FILE_LIMIT}`);
  }

  if (entrypoint) args.push('--entrypoint', entrypoint);
  args.push('-w', '/src');
  args.push(image);
  args.push(...commandArgs);

  return args;
}

/**
 * Executes a security scanner inside a Stage 1 hardened ephemeral Docker container.
 *
 * Enforces:
 * - Stage 1 security isolation flags
 * - Hard timeout with automatic docker kill
 * - Maximum stdout byte stream limit to protect host memory
 * - Non-root least-privileged execution
 */
export async function runDockerScanner(
  options: RunDockerScannerOptions
): Promise<RunDockerScannerResult> {
  const {
    scanId,
    scannerName,
    workspacePath,
    rulesPath,
    image = env.SEMGREP_IMAGE,
    commandArgs = [
      'semgrep',
      'scan',
      '--json',
      '--config', '/rules',
      '--no-git-ignore',
      '--disable-version-check',
      '--metrics=off',
      '/src',
    ],
    timeoutMs = env.SEMGREP_TIMEOUT_MS,
    signal,
    entrypoint,
    memoryLimit = env.SEMGREP_MEMORY_LIMIT,
    maxStdoutBytes = env.MAX_SCANNER_STDOUT_BYTES,
    homeTmpfs,
    extraEnv,
    extraMounts,
    trivyCache,
  } = options;

  const workspaceVolume = env.SCAN_WORKSPACE_VOLUME;
  const remoteDaemon = Boolean(
    (process.env.DOCKER_HOST && !process.env.DOCKER_HOST.startsWith('unix:')) ||
    (process.env.DOCKER_CONTEXT && process.env.DOCKER_CONTEXT !== 'default')
  );
  if ((remoteDaemon || workspaceVolume) &&
      (!workspaceVolume || rulesPath || extraMounts?.some((mount) => mount.type !== 'volume'))) {
    throw new Error('Scanner containers require shared volumes and image-bundled rules with a remote Docker daemon');
  }
  if (trivyCache && scannerName !== 'trivy') throw new Error('Writable cache is only available to Trivy');
  if (signal?.aborted) throw new ScannerTimeoutError('Scanner execution cancelled');

  const containerName = `saferepo-scan-${scanId}-${scannerName}`;
  const startTime = Date.now();

  const dockerArgs = buildStage1DockerArgs({
    containerName,
    workspacePath,
    rulesPath,
    image,
    memoryLimit,
    commandArgs,
    entrypoint,
    workspaceVolume,
    homeTmpfs,
    extraEnv,
    extraMounts,
    trivyCache,
  });

  logger.info(
    { scanId, scanner: scannerName, containerName, image },
    'Spawning hardened Docker scanner container'
  );

  return new Promise<RunDockerScannerResult>((resolve, reject) => {
    let finished = false;
    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];
    let totalStdoutBytes = 0;
    let totalStderrBytes = 0;

    function release() {
      finished = true;
      clearTimeout(timer);
      signal?.removeEventListener('abort', cancel);
    }

    function stop(error: Error) {
      if (finished) return;
      release();
      proc.stdout?.destroy();
      proc.stderr?.destroy();
      proc.kill('SIGKILL');
      void killDockerContainer(containerName).catch(() => {
        logger.warn({ containerName }, 'Failed to start Docker cleanup');
      }).finally(() => reject(error));
    }

    function cancel() {
      stop(new ScannerTimeoutError('Scanner execution cancelled'));
    }

    const proc = spawn('docker', dockerArgs, { shell: false, env: dockerCliEnv() });
    const timer = setTimeout(() => {
      stop(new ScannerTimeoutError(`Scanner execution timed out after ${timeoutMs / 1000}s`));
    }, timeoutMs);
    signal?.addEventListener('abort', cancel, { once: true });

    proc.stdout?.on('data', (chunk: Buffer) => {
      if (finished) return;
      totalStdoutBytes += chunk.length;
      if (totalStdoutBytes > maxStdoutBytes) {
        stop(new OutputSizeExceededError('Scanner stdout exceeded the configured size limit'));
        return;
      }
      stdout.push(chunk);
    });

    proc.stderr?.on('data', (chunk: Buffer) => {
      if (finished) return;
      totalStderrBytes += chunk.length;
      if (totalStderrBytes > maxStdoutBytes) {
        stop(new OutputSizeExceededError('Scanner stderr exceeded the configured size limit'));
        return;
      }
      stderr.push(chunk);
    });

    proc.once('error', (err: Error) => {
      if (finished) return;
      release();
      reject(err);
    });

    proc.once('close', (exitCode: number | null) => {
      if (finished) return;
      if (exitCode === null) {
        stop(new Error('Docker scanner did not exit normally'));
        return;
      }
      release();

      const durationMs = Date.now() - startTime;
      logger.info(
        { scanId, scanner: scannerName, exitCode, durationMs, stdoutBytes: totalStdoutBytes },
        'Docker scanner container exited'
      );

      resolve({
        stdout: Buffer.concat(stdout, totalStdoutBytes).toString('utf-8'),
        stderr: Buffer.concat(stderr, totalStderrBytes).toString('utf-8'),
        exitCode,
        durationMs,
      });
    });
  });
}

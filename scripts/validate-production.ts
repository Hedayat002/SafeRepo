/**
 * Checks a resolved production Compose model from stdin. Render it with
 * synthetic values and the embedded-mongo profile. This process has no Docker
 * socket and never opens an environment file or prints interpolated values.
 */
import fs from 'node:fs';

interface Service {
  privileged?: boolean;
  command?: string[];
  ports?: Array<{ published?: string | number }>;
  volumes?: Array<{ source?: string; target?: string; read_only?: boolean }>;
  networks?: Record<string, unknown>;
  environment?: Record<string, string>;
}

interface ComposeModel {
  services: Record<string, Service>;
  networks: Record<string, { internal?: boolean }>;
  volumes: Record<string, { name?: string }>;
}

function validate({ services, networks, volumes }: ComposeModel): string[] {
  const checks: Array<[boolean, string]> = [];
  const caddy = services.caddy;
  const web = services.web;
  const worker = services.worker;
  const proxy = services['docker-proxy'];
  const egress = services['worker-egress'];
  const mongo = services.mongo;

  if (!caddy || !web || !worker || !proxy || !egress || !mongo) {
    return ['Render the complete production model with the embedded-mongo profile'];
  }

  const socket = '/var/run/docker.sock';
  const socketMounts = Object.entries(services).flatMap(([name, service]) =>
    (service.volumes ?? []).filter(({ source, target }) => source === socket || target === socket)
      .map((mount) => ({ name, ...mount }))
  );
  checks.push(
    [Object.values(services).every((service) => !service.privileged), 'No service is privileged'],
    [Object.entries(services).every(([name, service]) => name === 'caddy' || !service.ports?.length), 'Only Caddy publishes ports'],
    [(caddy.ports ?? []).map(({ published }) => String(published)).sort().join(',') === '443,80', 'Caddy publishes ports 80 and 443'],
    [socketMounts.length === 1 && socketMounts[0].name === 'docker-proxy' &&
      socketMounts[0].source === socket && socketMounts[0].target === socket &&
      socketMounts[0].read_only === true, 'Only the Docker proxy mounts the socket read-only'],
    [Object.keys(proxy.networks ?? {}).join(',') === 'worker-proxy-net' &&
      !Object.hasOwn(web.networks ?? {}, 'worker-proxy-net'), 'Docker proxy stays on its worker-only network'],
    [['AUTH', 'BUILD', 'EXEC', 'NETWORKS', 'SECRETS', 'SYSTEM', 'VOLUMES']
      .every((name) => proxy.environment?.[name] === '0'), 'High-risk Docker proxy API categories are disabled'],
    [mongo.command?.includes('--auth') === true, 'Embedded MongoDB requires authentication'],
    [Object.keys(mongo.networks ?? {}).join(',') === 'backend-net' &&
      networks['backend-net']?.internal === true, 'MongoDB stays on its internal backend network'],
    [Object.keys(worker.networks ?? {}).length > 0 &&
      Object.keys(worker.networks ?? {}).every((name) => networks[name]?.internal === true), 'Worker networks are internal'],
    [worker.environment?.HTTPS_PROXY === 'http://worker-egress:3128' &&
      worker.environment.DOCKER_HOST === 'tcp://docker-proxy:2375', 'Worker uses the isolated egress and Docker proxies'],
    [Boolean(volumes.saferepo_workspaces?.name) &&
      worker.environment?.SCAN_WORKSPACE_VOLUME === volumes.saferepo_workspaces.name, 'Workspace volume reference matches the project volume'],
    [worker.environment?.SEMGREP_IMAGE === 'saferepo-semgrep:1.100.0-rules1' &&
      worker.environment.TRIVY_IMAGE === 'aquasec/trivy:0.59.1' &&
      worker.environment.GITLEAKS_IMAGE === 'zricethezav/gitleaks:v8.24.0', 'Worker uses the expected scanner image tags'],
    [Boolean(worker.environment?.TRIVY_DB_VOLUME) &&
      worker.environment?.TRIVY_DB_VOLUME === volumes.saferepo_trivy_db?.name &&
      worker.volumes?.some(({ source, target, read_only }) => source === 'saferepo_trivy_db' &&
        target === '/opt/trivy-db' && read_only === true) === true, 'Worker mounts the project Trivy database read-only']
  );

  return checks.filter(([passed]) => !passed).map(([, message]) => message);
}

try {
  const failures = validate(JSON.parse(fs.readFileSync(0, 'utf8')) as ComposeModel);
  for (const failure of failures) console.error(`[FAIL] ${failure}`);
  if (failures.length > 0) process.exitCode = 1;
  else console.log('[PASS] Resolved Compose topology checks passed');
} catch {
  console.error('[FAIL] Provide a valid resolved Compose JSON model on stdin');
  process.exitCode = 1;
}

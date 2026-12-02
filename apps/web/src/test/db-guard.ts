import { existsSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import type { Connection } from 'mongoose';

export function assertDockerTestRuntime(
  platform = process.platform,
  optedIn = process.env.SAFEREPO_TEST_CONTAINER,
  dockerMarker = existsSync('/.dockerenv'),
): void {
  if (platform !== 'linux' || !dockerMarker || optedIn !== '1') {
    throw new Error('Tests require the dedicated Linux Docker Compose test service.');
  }
}

export const TEST_MONGO_HOST = 'test-mongo';
export function createTestTarget(id = randomUUID()): { name: string; uri: string } {
  if (!/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(id)) {
    throw new Error('Invalid test database identity');
  }
  const name = 'saferepo_test_' + id.replace(/-/g, '');
  // These are deliberately test-only credentials for the isolated tmpfs service.
  return { name, uri: 'mongodb://saferepo-test:disposable-test-only@test-mongo:27017/' +
    name + '?authSource=admin&directConnection=true' };
}

export function assertFreshConnection(connection: Connection): void {
  if (connection.readyState !== 0) {
    throw new Error('Refusing to reuse an existing MongoDB connection in tests');
  }
}

export function assertOwnedConnection(
  connection: Connection,
  name: string,
  client: ReturnType<Connection['getClient']>,
): void {
  assertDockerTestRuntime();
  if (!/^saferepo_test_[a-f0-9]{32}$/.test(name) ||
      connection.readyState !== 1 || connection.name !== name ||
      connection.db?.databaseName !== name || connection.host !== TEST_MONGO_HOST ||
      connection.port !== 27017 || connection.getClient() !== client) {
    throw new Error('Refusing cleanup: connection is not the authorized disposable test database');
  }
}

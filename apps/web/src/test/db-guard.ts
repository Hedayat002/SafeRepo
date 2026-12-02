import { existsSync } from 'node:fs';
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

const TEST_MONGO_HOST = 'test-mongo';
const TEST_MONGO_USER = 'saferepo-test';

export function createTestTarget(project: string | undefined, ambientUri: string | undefined) {
  if (ambientUri !== undefined) {
    throw new Error('Refusing ambient MONGODB_URI in the test runner');
  }

  const match = /^saferepo-test-([a-f0-9]{32})$/.exec(project ?? '');
  if (!match) {
    throw new Error('Tests require a fresh saferepo-test Compose project name');
  }

  const [, id] = match;
  const name = `saferepo_test_${id}`;
  return {
    name,
    uri: `mongodb://${TEST_MONGO_USER}:disposable-${id}@${TEST_MONGO_HOST}:27017/${name}?directConnection=true`,
  };
}

export function assertFreshConnection(connection: Connection): void {
  if (connection.readyState !== 0) {
    throw new Error('Refusing to reuse an existing MongoDB connection in tests');
  }
}

export async function assertAuthenticatedIdentity(connection: Connection, name: string): Promise<void> {
  const status = await connection.db?.command({ connectionStatus: 1 });
  const { authenticatedUsers, authenticatedUserRoles } = status?.authInfo ?? {};
  if (!Array.isArray(authenticatedUsers) || authenticatedUsers.length !== 1 ||
      authenticatedUsers[0]?.user !== TEST_MONGO_USER || authenticatedUsers[0]?.db !== name ||
      !Array.isArray(authenticatedUserRoles) || authenticatedUserRoles.length !== 1 ||
      authenticatedUserRoles[0]?.role !== 'readWrite' || authenticatedUserRoles[0]?.db !== name) {
    throw new Error('MongoDB test credentials are not restricted to the disposable test database');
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

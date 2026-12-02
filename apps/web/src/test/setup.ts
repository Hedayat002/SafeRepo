import mongoose from 'mongoose';
import { beforeAll, afterAll, afterEach } from 'vitest';
import { assertDockerTestRuntime, assertFreshConnection, assertOwnedConnection, createTestTarget } from './db-guard';

// Setup files run before test module imports. Never accept an ambient database URI.
assertDockerTestRuntime();
assertFreshConnection(mongoose.connection);
const target = createTestTarget();
Object.assign(process.env, {
  NODE_ENV: 'test',
  MONGODB_URI: target.uri,
  GITHUB_APP_ID: 'test-app-id',
  GITHUB_CLIENT_ID: 'test-client-id',
  GITHUB_CLIENT_SECRET: 'test-client-secret',
  SESSION_SECRET: 'test-session-secret-that-is-at-least-32-characters-long',
  NEXT_PUBLIC_APP_URL: 'http://localhost:3000',
  ALLOWED_ORIGINS: 'http://localhost:3000',
});

let client: ReturnType<typeof mongoose.connection.getClient> | undefined;

beforeAll(async () => {
  assertDockerTestRuntime();
  assertFreshConnection(mongoose.connection);
  if (process.env.MONGODB_URI !== target.uri) {
    throw new Error('Unexpected test database configuration');
  }
  await mongoose.connect(target.uri, { bufferCommands: false, serverSelectionTimeoutMS: 5000 });
  client = mongoose.connection.getClient();
  assertOwnedConnection(mongoose.connection, target.name, client);
  const cache = global.mongooseCache ??= { conn: null, promise: null };
  cache.conn = mongoose;
  cache.promise = Promise.resolve(mongoose);
});

afterEach(async () => {
  if (!client) throw new Error('Test database was not initialized');
  assertOwnedConnection(mongoose.connection, target.name, client);
  for (const collection of Object.values(mongoose.connection.collections)) {
    assertOwnedConnection(mongoose.connection, target.name, client);
    await collection.deleteMany({});
  }
});

afterAll(async () => {
  if (!client) return;
  assertOwnedConnection(mongoose.connection, target.name, client);
  await mongoose.disconnect();
  if (global.mongooseCache) {
    global.mongooseCache.conn = null;
    global.mongooseCache.promise = null;
  }
});

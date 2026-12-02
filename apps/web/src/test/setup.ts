import mongoose from 'mongoose';
import { beforeAll, beforeEach, afterAll, afterEach } from 'vitest';
import {
  assertAuthenticatedIdentity,
  assertDockerTestRuntime,
  assertFreshConnection,
  assertOwnedConnection,
  createTestTarget,
} from './db-guard';

// Setup files run before test module imports. Never accept an ambient database URI.
assertDockerTestRuntime();
assertFreshConnection(mongoose.connection);
const target = createTestTarget(process.env.SAFEREPO_TEST_PROJECT, process.env.MONGODB_URI);
const cache = global.mongooseCache ??= { conn: null, promise: null };
Object.assign(process.env, {
  NODE_ENV: 'test',
  MONGODB_URI: target.uri,
  GITHUB_APP_ID: 'test-app-id',
  GITHUB_CLIENT_ID: 'test-client-id',
  GITHUB_CLIENT_SECRET: 'test-client-secret',
  GITHUB_TOKEN_ACTIVE_KEY_ID: 'fixture',
  GITHUB_TOKEN_ENCRYPTION_KEYS: 'fixture:' + Buffer.alloc(32, 3).toString('base64'),
  SESSION_SECRET: 'test-session-secret-that-is-at-least-32-characters-long',
  NEXT_PUBLIC_APP_URL: 'http://localhost:3000',
  ALLOWED_ORIGINS: 'http://localhost:3000',
});

let client: ReturnType<typeof mongoose.connection.getClient> | undefined;
let verified = false;

beforeAll(async () => {
  assertDockerTestRuntime();
  assertFreshConnection(mongoose.connection);
  if (process.env.MONGODB_URI !== target.uri || cache.conn || cache.promise) {
    throw new Error('Unexpected test database configuration');
  }
  await mongoose.connect(target.uri, { bufferCommands: false, serverSelectionTimeoutMS: 5000 });
  client = mongoose.connection.getClient();
  assertOwnedConnection(mongoose.connection, target.name, client);
  await assertAuthenticatedIdentity(mongoose.connection, target.name);
  cache.conn = mongoose;
  cache.promise = Promise.resolve(mongoose);
  verified = true;
});

beforeEach(() => {
  if (!verified || !client) throw new Error('Test database was not verified');
  assertOwnedConnection(mongoose.connection, target.name, client);
});

afterEach(async () => {
  if (!verified || !client) return;
  assertOwnedConnection(mongoose.connection, target.name, client);
  for (const collection of Object.values(mongoose.connection.collections)) {
    assertOwnedConnection(mongoose.connection, target.name, client);
    await collection.deleteMany({});
  }
});

afterAll(async () => {
  try {
    if (client && mongoose.connection.getClient() === client) {
      await mongoose.connection.close();
    }
  } finally {
    if (cache.conn === mongoose) {
      cache.conn = null;
      cache.promise = null;
    }
    if (process.env.MONGODB_URI === target.uri) {
      delete process.env.MONGODB_URI;
    }
  }
});

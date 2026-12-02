import mongoose from 'mongoose';
import { describe, expect, it } from 'vitest';
import {
  assertAuthenticatedIdentity,
  assertDockerTestRuntime,
  assertFreshConnection,
  assertOwnedConnection,
  createTestTarget,
} from './db-guard';

const project = 'saferepo-test-0123456789abcdef0123456789abcdef';

describe('disposable Docker database guard', () => {
  it('requires Linux, Docker, and explicit opt-in', () => {
    expect(() => assertDockerTestRuntime('linux', '1', true)).not.toThrow();
    expect(() => assertDockerTestRuntime('win32', '1', true)).toThrow();
    expect(() => assertDockerTestRuntime('linux', '1', false)).toThrow();
    expect(() => assertDockerTestRuntime('linux', '0', true)).toThrow();
  });

  it('accepts only the dedicated project identity and rejects ambient database URIs', () => {
    expect(createTestTarget(project, undefined).name).toBe('saferepo_test_0123456789abcdef0123456789abcdef');
    expect(() => createTestTarget('saferepo', undefined)).toThrow();
    expect(() => createTestTarget(undefined, undefined)).toThrow();
    expect(() => createTestTarget(project, 'mongodb://test-mongo:27017/saferepo_test')).toThrow();
  });

  it('accepts only the active database owned by the runner', async () => {
    const connection = mongoose.connection;
    const client = connection.getClient();
    const { name, uri } = createTestTarget(process.env.SAFEREPO_TEST_PROJECT, undefined);
    expect(() => assertFreshConnection(connection)).toThrow();
    expect(() => assertOwnedConnection(connection, name, client)).not.toThrow();
    expect(() => assertOwnedConnection(connection, name, new mongoose.mongo.MongoClient(uri))).toThrow();
    expect(() => assertOwnedConnection(connection, 'saferepo_test_' + '0'.repeat(32), client)).toThrow();
    await expect(assertAuthenticatedIdentity(connection, name)).resolves.toBeUndefined();
  });

  it('cannot read collections outside the disposable database', async () => {
    await expect(mongoose.connection.getClient().db('saferepo_test_outside_scope')
      .command({ listCollections: 1 })).rejects.toMatchObject({ code: 13 });
  });
});

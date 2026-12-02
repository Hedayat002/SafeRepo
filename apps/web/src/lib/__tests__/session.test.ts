import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Session } from '@/models/session';
import { User } from '@/models/user';
import { createSession, destroyAllUserSessions, destroySession, getSession, getGitHubTokenForSessionRecord } from '@/lib/session';
import { claimNextScanJob, enqueueScanJob } from '@/lib/scanner/queue';
import { Scan } from '@/models/scan';

describe('Server-side session credentials', () => {
  let userId: string;
  const syntheticToken = 'fixture-oauth-token';

  beforeEach(async () => {
    const user = await User.create({ githubId: 'sm-user', username: 'smuser' });
    userId = user._id.toString();
  });

  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it('stores authenticated ciphertext and returns an opaque cookie ID', async () => {
    const sessionId = await createSession(userId, syntheticToken);
    const stored = await Session.collection.findOne({ sessionId });
    const session = await getSession(sessionId);

    expect(sessionId).toMatch(/^[0-9a-f-]{36}$/);
    expect(stored?.githubAccessToken).toBeUndefined();
    expect(stored?.githubAccessTokenCiphertext).toMatch(/^v1\.fixture\./);
    expect(stored?.githubAccessTokenCiphertext).not.toContain(syntheticToken);
    expect(session).toMatchObject({ userId, sessionId, githubAccessToken: syntheticToken });
    expect(session?.sessionRecordId).not.toBe(sessionId);
  });

  it('rejects plaintext legacy rows without modifying them', async () => {
    const user = await User.findById(userId).orFail();
    const legacy = await Session.collection.insertOne({
      userId: user._id,
      sessionId: 'legacy-fixture',
      githubAccessToken: syntheticToken,
      expiresAt: new Date(Date.now() + 60_000),
      createdAt: new Date(),
    });

    expect(await getSession('legacy-fixture')).toBeNull();
    expect(await getGitHubTokenForSessionRecord(legacy.insertedId.toString(), userId)).toBeNull();
    expect(await Session.collection.findOne({ _id: legacy.insertedId })).toMatchObject({
      githubAccessToken: syntheticToken,
    });
  });

  it('rejects ciphertext copied between sessions and altered ciphertext', async () => {
    const firstId = await createSession(userId, syntheticToken);
    const secondId = await createSession(userId, syntheticToken);
    const first = await Session.findOne({ sessionId: firstId }).select('+githubAccessTokenCiphertext').orFail();
    const second = await Session.findOne({ sessionId: secondId }).select('+githubAccessTokenCiphertext').orFail();
    expect(first.githubAccessTokenCiphertext).not.toBe(second.githubAccessTokenCiphertext);

    await Session.updateOne({ sessionId: secondId }, {
      githubAccessTokenCiphertext: first.githubAccessTokenCiphertext,
    });
    expect(await getSession(secondId)).toBeNull();

    const [version, keyId, nonce, tag, ciphertext] = first.githubAccessTokenCiphertext.split('.');
    const modified = (ciphertext[0] === 'a' ? 'b' : 'a') + ciphertext.slice(1);
    await Session.updateOne({ sessionId: firstId }, {
      githubAccessTokenCiphertext: [version, keyId, nonce, tag, modified].join('.'),
    });
    expect(await getSession(firstId)).toBeNull();
  });

  it('retains prior keys during rotation and requires reauthentication after retirement', async () => {
    const oldKeyring = process.env.GITHUB_TOKEN_ENCRYPTION_KEYS;
    const previous = await createSession(userId, syntheticToken);
    const nextKey = `next:${Buffer.alloc(32, 9).toString('base64')}`;
    vi.stubEnv('GITHUB_TOKEN_ENCRYPTION_KEYS', `${nextKey},${oldKeyring}`);
    vi.stubEnv('GITHUB_TOKEN_ACTIVE_KEY_ID', 'next');

    const current = await createSession(userId, 'new-token');
    expect((await getSession(previous))?.githubAccessToken).toBe(syntheticToken);
    expect((await getSession(current))?.githubAccessToken).toBe('new-token');

    vi.stubEnv('GITHUB_TOKEN_ENCRYPTION_KEYS', nextKey);
    expect(await getSession(previous)).toBeNull();
    expect((await getSession(current))?.githubAccessToken).toBe('new-token');
  });

  it('refuses session creation when the encryption configuration is missing', async () => {
    vi.stubEnv('GITHUB_TOKEN_ENCRYPTION_KEYS', '');
    await expect(createSession(userId, syntheticToken)).rejects.toThrow(/encryption keys/i);
    expect(await Session.countDocuments({ userId })).toBe(0);
  });

  it('uses GitHub expiry when it precedes the configured session expiration', async () => {
    const expiresAt = new Date(Date.now() + 60_000);
    const sessionId = await createSession(userId, syntheticToken, expiresAt);
    expect((await getSession(sessionId))?.expiresAt).toEqual(expiresAt);
    const expiredSessionId = await createSession(userId, syntheticToken, new Date(Date.now() - 1));
    expect(await getSession(expiredSessionId)).toBeNull();
  });

  it('gives a claimed scan only the credential of its exact live owner session', async () => {
    const firstId = await createSession(userId, syntheticToken);
    const secondId = await createSession(userId, 'another-fixture-token');
    const session = await getSession(firstId);
    const other = await User.create({ githubId: 'other', username: 'other' });
    const scan = await enqueueScanJob({
      userId,
      credentialSessionId: session!.sessionRecordId,
      repositoryOwner: 'fixture-org',
      repositoryName: 'fixture-repo',
      branch: 'main',
      repositoryUrl: 'https://github.com/fixture-org/fixture-repo',
    });

    const stored = await Scan.collection.findOne({ _id: scan._id });
    expect(stored?.credentialSessionId?.toString()).toBe(session!.sessionRecordId);
    expect(JSON.stringify(stored)).not.toContain(syntheticToken);
    expect(JSON.stringify(stored)).not.toContain(firstId);
    expect((await Scan.findById(scan._id))?.credentialSessionId).toBeUndefined();

    const claimed = await claimNextScanJob('fixture-worker');
    const recordId = claimed!.credentialSessionId!.toString();
    expect(await getGitHubTokenForSessionRecord(recordId, other._id.toString())).toBeNull();
    expect(await getSession(recordId)).toBeNull();
    expect(await getGitHubTokenForSessionRecord(recordId, userId)).toBe(syntheticToken);

    await destroySession(firstId);
    expect(await getGitHubTokenForSessionRecord(recordId, userId)).toBeNull();
    expect((await getSession(secondId))?.githubAccessToken).toBe('another-fixture-token');
    await destroyAllUserSessions(userId);
    expect(await getSession(secondId)).toBeNull();
  });
});

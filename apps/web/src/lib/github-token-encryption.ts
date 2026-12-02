import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

const KEY_ID = /^[A-Za-z0-9_-]{1,32}$/;
const ENCODED_KEY = /^[A-Za-z0-9+/]{43}=$/;
export const TOKEN_ENVELOPE = /^v1\.[A-Za-z0-9_-]{1,32}\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]+$/;

function readKeyring(): { activeId: string; activeKey: Buffer; keys: Map<string, Buffer> } {
  const activeId = process.env.GITHUB_TOKEN_ACTIVE_KEY_ID ?? '';
  const keys = new Map<string, Buffer>();

  for (const entry of (process.env.GITHUB_TOKEN_ENCRYPTION_KEYS ?? '').split(',')) {
    const [id, encodedKey, extra] = entry.split(':');
    if (!KEY_ID.test(id) || !ENCODED_KEY.test(encodedKey ?? '') || extra !== undefined || keys.has(id)) {
      throw new Error('GitHub token encryption keys are missing or invalid');
    }
    const key = Buffer.from(encodedKey, 'base64');
    if (key.toString('base64') !== encodedKey) {
      throw new Error('GitHub token encryption keys are invalid');
    }
    keys.set(id, key);
  }

  const activeKey = keys.get(activeId);
  if (!activeKey) {
    throw new Error('GitHub token active encryption key is unavailable');
  }

  return { activeId, activeKey, keys };
}

export function assertGitHubTokenEncryptionConfigured(): void {
  readKeyring();
}

function associatedData(keyId: string, sessionId: string, userId: string): Buffer {
  return Buffer.from(JSON.stringify(['saferepo-github-user-token', 'v1', keyId, sessionId, userId]));
}

export function encryptGitHubToken(token: string, sessionId: string, userId: string): string {
  if (!token) throw new Error('GitHub access token is missing');
  const { activeId, activeKey } = readKeyring();
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', activeKey, nonce);
  cipher.setAAD(associatedData(activeId, sessionId, userId));
  const ciphertext = Buffer.concat([cipher.update(token, 'utf8'), cipher.final()]);
  return ['v1', activeId, nonce.toString('base64url'), cipher.getAuthTag().toString('base64url'),
    ciphertext.toString('base64url')].join('.');
}

export function decryptGitHubToken(
  envelope: string,
  sessionId: string,
  userId: string
): string | null {
  if (!TOKEN_ENVELOPE.test(envelope)) return null;
  const [, keyId, nonce, tag, ciphertext] = envelope.split('.');
  const { keys } = readKeyring();
  const key = keys.get(keyId);
  if (!key) return null;

  try {
    const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(nonce, 'base64url'));
    decipher.setAAD(associatedData(keyId, sessionId, userId));
    decipher.setAuthTag(Buffer.from(tag, 'base64url'));
    return Buffer.concat([
      decipher.update(Buffer.from(ciphertext, 'base64url')),
      decipher.final(),
    ]).toString('utf8');
  } catch {
    return null;
  }
}

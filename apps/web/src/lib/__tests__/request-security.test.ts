import { afterEach, describe, expect, it, vi } from 'vitest';
import { ForbiddenError } from '@/lib/errors';
import { getOAuthClientKey, requireAllowedOrigin } from '@/lib/request-security';

describe('request security', () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it('accepts an allowed origin as an exact scheme, host and port', () => {
    expect(() => requireAllowedOrigin(new Headers({ origin: 'http://localhost:3000' }))).not.toThrow();
    expect(() => requireAllowedOrigin(new Headers({ origin: 'https://localhost:3000' }))).toThrow(ForbiddenError);
    expect(() => requireAllowedOrigin(new Headers({ origin: 'http://localhost:80' }))).toThrow(ForbiddenError);
  });

  it('ignores proxy metadata in the local rate-limit bucket', () => {
    expect(getOAuthClientKey(new Headers({ 'x-forwarded-for': '192.0.2.1' }))).toBe('local');
  });

  it('requires configured, authenticated ingress metadata for production OAuth', () => {
    vi.stubEnv('NODE_ENV', 'production');
    vi.stubEnv('SAFEREPO_INGRESS_TOKEN', '');
    const headers = new Headers({ 'x-saferepo-client-ip': '192.0.2.1' });
    expect(() => getOAuthClientKey(headers)).toThrow(ForbiddenError);

    const testToken = 'ab'.repeat(32);
    vi.stubEnv('SAFEREPO_INGRESS_TOKEN', testToken);
    expect(() => getOAuthClientKey(headers)).toThrow(ForbiddenError);

    headers.set('x-saferepo-ingress-token', '01'.repeat(32));
    expect(() => getOAuthClientKey(headers)).toThrow(ForbiddenError);

    headers.set('x-saferepo-ingress-token', testToken);
    expect(getOAuthClientKey(headers)).toBe('192.0.2.1');

    headers.set('x-saferepo-client-ip', '2001:db8::1');
    expect(getOAuthClientKey(headers)).toBe('2001:db8::1');

    headers.set('x-saferepo-client-ip', 'invalid');
    expect(() => getOAuthClientKey(headers)).toThrow(ForbiddenError);
  });
});

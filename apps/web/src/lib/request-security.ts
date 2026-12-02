import { timingSafeEqual } from 'node:crypto';
import { isIP } from 'node:net';
import { env } from '@/lib/env';
import { ForbiddenError } from '@/lib/errors';

/**
 * Browser mutations use cookies for authentication. Require an exact allowed
 * HTTP origin, including scheme and non-default port, before changing state.
 */
export function requireAllowedOrigin(headers: Headers): void {
  const origin = headers.get('origin');
  const allowedOrigins = env.ALLOWED_ORIGINS.split(',').map((entry) => entry.trim());

  if (origin && allowedOrigins.includes(origin)) {
    try {
      const url = new URL(origin);
      if ((url.protocol === 'http:' || url.protocol === 'https:') && url.origin === origin) {
        return;
      }
    } catch {
      // Malformed origins use the same response as missing or untrusted origins.
    }
  }

  throw new ForbiddenError('Request origin is not allowed');
}

/**
 * Caddy sets both headers from server-controlled values. A direct request
 * cannot select its production OAuth rate-limit bucket without the ingress
 * token. Local runs have a single bucket and ignore forwarding headers.
 */
export function getOAuthClientKey(headers: Headers): string {
  if (process.env.NODE_ENV !== 'production') {
    return 'local';
  }

  const expected = process.env.SAFEREPO_INGRESS_TOKEN;
  const supplied = headers.get('x-saferepo-ingress-token');
  const tokenFormat = /^[a-f0-9]{64}$/;

  if (
    !expected || !tokenFormat.test(expected) ||
    !supplied || !tokenFormat.test(supplied) ||
    !timingSafeEqual(Buffer.from(expected, 'hex'), Buffer.from(supplied, 'hex'))
  ) {
    throw new ForbiddenError('Trusted ingress is required');
  }

  const address = headers.get('x-saferepo-client-ip');
  if (!address || isIP(address) === 0) {
    throw new ForbiddenError('Trusted ingress is required');
  }
  return address;
}

import { NextResponse } from 'next/server';
import { destroySession, getSessionIdFromCookies, clearSessionCookie } from '@/lib/session';
import { formatErrorResponse, UnauthorizedError } from '@/lib/errors';
import { logger } from '@/lib/logger';
import { requireAllowedOrigin } from '@/lib/request-security';

/**
 * POST /api/v1/auth/logout
 *
 * Destroys the server-side session and clears the session cookie.
 * Returns 401 when no session cookie is present.
 */
export async function POST(request: Request): Promise<NextResponse> {
  try {
    requireAllowedOrigin(request.headers);

    const sessionId = await getSessionIdFromCookies();
    if (!sessionId) throw new UnauthorizedError();

    // Revocation needs the opaque bearer cookie, even if its token can no longer be decrypted.
    await destroySession(sessionId);
    await clearSessionCookie();

    logger.info('User logged out');

    return NextResponse.json({ message: 'Logged out' });
  } catch (err) {
    const { body, status } = formatErrorResponse(err);
    return NextResponse.json(body, { status });
  }
}

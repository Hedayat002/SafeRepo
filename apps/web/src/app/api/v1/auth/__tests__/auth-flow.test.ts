import { createTestSession } from '@/test/session-fixture';
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { User } from '@/models/user';
import { Session } from '@/models/session';
import { GET as getMeHandler } from '@/app/api/v1/auth/me/route';
import { POST as logoutHandler } from '@/app/api/v1/auth/logout/route';
import * as sessionModule from '@/lib/session';

describe('Auth API Routes', () => {
  beforeEach(async () => {
    await User.deleteMany({});
    await Session.deleteMany({});
  });

  describe('GET /api/v1/auth/me', () => {
    it('should return 401 when not authenticated', async () => {
      vi.spyOn(sessionModule, 'getSessionIdFromCookies').mockResolvedValue(undefined);

      const response = await getMeHandler();
      expect(response.status).toBe(401);

      const json = await response.json();
      expect(json.error.code).toBe('UNAUTHORIZED');
    });

    it('should return user profile when authenticated', async () => {
      const user = await User.create({
        githubId: 'auth-test-id',
        username: 'octocat',
        displayName: 'The Octocat',
        email: 'octocat@github.com',
        avatarUrl: 'https://github.com/images/error/octocat_happy.gif',
      });

      const session = await createTestSession({
        sessionId: 'valid-session-id-123',
        userId: user._id,
        githubAccessToken: 'ghu_dummy_token',
        expiresAt: new Date(Date.now() + 86400000),
      });

      vi.spyOn(sessionModule, 'getSessionIdFromCookies').mockResolvedValue(session.sessionId);

      const response = await getMeHandler();
      expect(response.status).toBe(200);

      const json = await response.json();
      expect(json.user.id).toBe(user._id.toString());
      expect(json.user.username).toBe('octocat');
      expect(json.user.displayName).toBe('The Octocat');
      expect(json.user.avatarUrl).toBe('https://github.com/images/error/octocat_happy.gif');
      // Ensure githubAccessToken and internal session details are never returned
      expect(json.user.githubAccessToken).toBeUndefined();
    });
  });

  describe('POST /api/v1/auth/logout', () => {
    it('should return 401 when not authenticated', async () => {
      vi.spyOn(sessionModule, 'getSessionIdFromCookies').mockResolvedValue(undefined);

      const response = await logoutHandler(new Request('http://localhost:3000/api/v1/auth/logout', {
        method: 'POST',
        headers: { origin: 'http://localhost:3000' },
      }));
      expect(response.status).toBe(401);

      const json = await response.json();
      expect(json.error.code).toBe('UNAUTHORIZED');
    });

    it('should destroy session and return success when authenticated', async () => {
      const user = await User.create({
        githubId: 'logout-user-id',
        username: 'logoutuser',
      });

      const session = await createTestSession({
        sessionId: 'logout-session-123',
        userId: user._id,
        githubAccessToken: 'ghu_dummy_token',
        expiresAt: new Date(Date.now() + 86400000),
      });

      vi.spyOn(sessionModule, 'getSessionIdFromCookies').mockResolvedValue(session.sessionId);
      const clearCookieSpy = vi.spyOn(sessionModule, 'clearSessionCookie').mockResolvedValue(undefined);

      const response = await logoutHandler(new Request('http://localhost:3000/api/v1/auth/logout', {
        method: 'POST',
        headers: { origin: 'http://localhost:3000' },
      }));
      expect(response.status).toBe(200);

      const json = await response.json();
      expect(json.message).toBe('Logged out');

      // Verify session was destroyed in DB
      const sessionInDb = await Session.findOne({ sessionId: session.sessionId });
      expect(sessionInDb).toBeNull();
      expect(clearCookieSpy).toHaveBeenCalled();
    });

    it('revokes a session encrypted by a retired key and clears its cookie', async () => {
      const user = await User.create({ githubId: 'rotation-logout', username: 'rotation-logout' });
      const session = await createTestSession({
        sessionId: 'rotation-logout-fixture',
        userId: user._id,
        githubAccessToken: 'synthetic-logout-token',
        expiresAt: new Date(Date.now() + 60_000),
      });
      vi.spyOn(sessionModule, 'getSessionIdFromCookies').mockResolvedValue(session.sessionId);
      const clearCookieSpy = vi.spyOn(sessionModule, 'clearSessionCookie').mockResolvedValue(undefined);
      vi.stubEnv('GITHUB_TOKEN_ACTIVE_KEY_ID', 'replacement');
      vi.stubEnv('GITHUB_TOKEN_ENCRYPTION_KEYS', `replacement:${Buffer.alloc(32, 8).toString('base64')}`);
      try {
        expect(await sessionModule.getSession(session.sessionId)).toBeNull();
        const response = await logoutHandler(new Request('http://localhost:3000/api/v1/auth/logout', {
          method: 'POST',
          headers: { origin: 'http://localhost:3000' },
        }));
        expect(response.status).toBe(200);
        expect(await Session.exists({ _id: session._id })).toBeNull();
        expect(clearCookieSpy).toHaveBeenCalled();
      } finally {
        vi.unstubAllEnvs();
      }
    });
  });
});

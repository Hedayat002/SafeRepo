import { encryptGitHubToken } from '@/lib/github-token-encryption';
import { Session, type ISession } from '@/models/session';

export function createTestSession(input: {
  sessionId: string;
  userId: string | ISession['userId'];
  githubAccessToken: string;
  expiresAt: Date;
}): Promise<ISession> {
  const { sessionId, userId, githubAccessToken, expiresAt } = input;
  return Session.create({
    sessionId,
    userId,
    githubAccessTokenCiphertext: encryptGitHubToken(githubAccessToken, sessionId, userId.toString()),
    expiresAt,
  });
}

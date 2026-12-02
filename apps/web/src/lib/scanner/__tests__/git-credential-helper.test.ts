import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

describe('Git credential helper', () => {
  const token = 'fixture-private-scan-token';

  function fill(url: string) {
    return spawnSync('git', ['credential', 'fill'], {
      timeout: 5000,
      input: `url=${url}\n\n`,
      encoding: 'utf8',
      env: {
        NODE_ENV: 'test',
        PATH: process.env.PATH,
        GIT_CONFIG_NOSYSTEM: '1',
        GIT_CONFIG_GLOBAL: '/dev/null',
        GIT_TERMINAL_PROMPT: '0',
        GIT_CONFIG_COUNT: '2',
        GIT_CONFIG_KEY_0: 'credential.useHttpPath',
        GIT_CONFIG_VALUE_0: 'true',
        GIT_CONFIG_KEY_1: 'credential.helper',
        GIT_CONFIG_VALUE_1: '!exec "$SAFEREPO_GIT_CREDENTIAL_HELPER"',
        SAFEREPO_GIT_CREDENTIAL_HELPER: path.resolve(__dirname, '../git-credential-saferepo.sh'),
        SAFEREPO_GIT_REPOSITORY_PATH: 'owner/private.git',
        SAFEREPO_GIT_ACCESS_TOKEN: token,
      },
    });
  }

  it('returns the fixture only for the authorized HTTPS repository', () => {
    const result = fill('https://github.com/owner/private.git');
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('username=x-access-token\n');
    expect(result.stdout).toContain(`password=${token}\n`);
    expect(result.stderr).not.toContain(token);
  });

  it.each([
    'http://github.com/owner/private.git',
    'https://example.test/owner/private.git',
    'https://github.com/owner/other.git',
  ])('withholds the fixture for %s', (url) => {
    const result = fill(url);
    expect(result.status).not.toBe(0);
    expect(result.stdout).not.toContain(token);
    expect(result.stderr).not.toContain(token);
  });
});

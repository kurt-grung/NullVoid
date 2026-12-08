/**
 * gitEnv Unit Tests
 */

import { describe, it, expect } from '@jest/globals';
import { gitEnv } from '../../src/lib/gitEnv';

describe('gitEnv', () => {
  it('drops variables that point git at another repository (set inside git hooks)', () => {
    const env = gitEnv({
      GIT_DIR: '/repo/.git',
      GIT_WORK_TREE: '/repo',
      GIT_INDEX_FILE: '/repo/.git/index',
      GIT_COMMON_DIR: '/repo/.git',
      GIT_PREFIX: 'sub/',
    });
    expect(env).toEqual({});
  });

  it('keeps unrelated variables, including other GIT_* settings', () => {
    const env = gitEnv({ PATH: '/usr/bin', HOME: '/home/u', GIT_TERMINAL_PROMPT: '0' });
    expect(env).toEqual({ PATH: '/usr/bin', HOME: '/home/u', GIT_TERMINAL_PROMPT: '0' });
  });

  it('does not modify the environment it is given', () => {
    const base = { GIT_DIR: '/repo/.git', PATH: '/usr/bin' };
    gitEnv(base);
    expect(base).toEqual({ GIT_DIR: '/repo/.git', PATH: '/usr/bin' });
  });
});

/**
 * Environment for git subprocesses that must resolve the repository from `cwd`.
 *
 * Git exports variables such as GIT_DIR to hooks (always from a worktree). If
 * they are inherited, a git command run in <dir> reads that repository, not the one
 * containing <dir>, so scanning from inside a hook would analyse the wrong repo.
 */
type Env = Record<string, string | undefined>;

const REPO_LOCATION_VARS = [
  'GIT_DIR',
  'GIT_WORK_TREE',
  'GIT_INDEX_FILE',
  'GIT_COMMON_DIR',
  'GIT_OBJECT_DIRECTORY',
  'GIT_ALTERNATE_OBJECT_DIRECTORIES',
  'GIT_NAMESPACE',
  'GIT_PREFIX',
];

export function gitEnv(base: Env = process.env): Env {
  const env = { ...base };
  for (const name of REPO_LOCATION_VARS) delete env[name];
  return env;
}

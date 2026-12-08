import { describe, it, expect, beforeEach, afterEach, jest } from '@jest/globals';
import { Command, Option } from '../../src/lib/cli';

class Exit extends Error {
  constructor(readonly code: number) {
    super(`exit ${code}`);
  }
}

describe('cli framework', () => {
  let out = '';
  let err = '';
  beforeEach(() => {
    out = '';
    err = '';
    jest
      .spyOn(process.stdout, 'write')
      .mockImplementation((s: string | Uint8Array) => ((out += String(s)), true));
    jest
      .spyOn(process.stderr, 'write')
      .mockImplementation((s: string | Uint8Array) => ((err += String(s)), true));
    jest.spyOn(process, 'exit').mockImplementation(((code?: number) => {
      throw new Exit(code ?? 0);
    }) as never);
  });
  afterEach(() => {
    jest.restoreAllMocks();
  });

  const run = (cmd: Command, ...args: string[]): number => {
    try {
      cmd.parse(['node', 'cli', ...args]);
      return 0;
    } catch (e) {
      if (e instanceof Exit) return e.code;
      throw e;
    }
  };

  const build = () => {
    const calls: Array<{ name: string; args: unknown[] }> = [];
    const program = new Command('tool').description('Test tool').version('1.2.3');
    program
      .argument('[target]', 'What to scan')
      .option('-d, --depth <n>', 'Depth', '5')
      .option('-v, --verbose', 'Verbose')
      .option('--no-ioc', 'Disable IoC')
      .addOption(new Option('-p, --parallel', 'Deprecated').hideHelp())
      .action((target, opts) => void calls.push({ name: 'root', args: [target, opts] }));
    program
      .command('verify <spec>')
      .description('Verify a package')
      .option('-j, --json', 'JSON output')
      .action((spec, opts) => void calls.push({ name: 'verify', args: [spec, opts] }));
    const rules = program.command('rules').description('Rules');
    rules
      .command('init')
      .argument('[file]', 'Output', 'rules.yml')
      .option('-f, --format <format>', 'Format', 'yaml')
      .action((file, opts) => void calls.push({ name: 'init', args: [file, opts] }));
    return { program, calls };
  };

  it('runs the root action with defaults, negations and option forms', () => {
    const { program, calls } = build();
    expect(run(program, 'lodash', '--depth=3', '-v', '--no-ioc')).toBe(0);
    expect(calls[0]).toEqual({
      name: 'root',
      args: ['lodash', { depth: '3', verbose: true, ioc: false }],
    });
    run(program, '-d2');
    expect(calls[1]?.args).toEqual([undefined, { depth: '2', ioc: true }]);
  });

  it('dispatches subcommands with their own options', () => {
    const { program, calls } = build();
    run(program, 'verify', 'pkg@1', '-j');
    run(program, 'rules', 'init', 'x.json', '-f', 'json');
    expect(calls).toEqual([
      { name: 'verify', args: ['pkg@1', { json: true }] },
      { name: 'init', args: ['x.json', { format: 'json' }] },
    ]);
  });

  it('prints help and version', () => {
    const { program } = build();
    expect(run(program, '--help')).toBe(0);
    expect(out).toContain('Usage: tool [options] [command] [target]');
    expect(out).toContain('-d, --depth <n>');
    expect(out).toContain('(default: "5")');
    expect(out).not.toContain('--parallel');
    expect(out).toContain('verify [options] <spec>');
    out = '';
    expect(run(program, '-V')).toBe(0);
    expect(out).toBe('1.2.3\n');
  });

  it('gives commands with subcommands an implicit help command', () => {
    const { program } = build();
    expect(run(program, 'rules', 'help', 'init')).toBe(0);
    expect(out).toContain('Usage: tool rules init [options] [file]');
    out = '';
    expect(run(program, 'rules')).toBe(1);
    expect(err).toContain('Usage: tool rules [options] [command]');
  });

  it('reports errors like commander', () => {
    const { program } = build();
    expect(run(program, '--bogus')).toBe(1);
    expect(err).toBe("error: unknown option '--bogus'\n");
    err = '';
    expect(run(program, 'verify')).toBe(1);
    expect(err).toBe("error: missing required argument 'spec'\n");
    err = '';
    expect(run(program, '--depth')).toBe(1);
    expect(err).toBe("error: option '-d, --depth <n>' argument missing\n");
    err = '';
    expect(run(program, 'rules', 'nope')).toBe(1);
    expect(err).toBe("error: unknown command 'nope'\n");
  });
});

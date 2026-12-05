import { describe, it, expect } from '@jest/globals';
import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { isNullVoidCode } from '../../src/lib/nullvoidDetection';
import { ENHANCED_RULES, applyRules } from '../../src/lib/rules';

const tsRoot = path.resolve(__dirname, '../..');
const libDir = path.join(tsRoot, 'src/lib');

describe('isNullVoidCode', () => {
  it("treats this repository's own scanner source as NullVoid code", () => {
    expect(isNullVoidCode(path.join(libDir, 'rules.ts'))).toBe(true);
    expect(isNullVoidCode(path.join(libDir, 'detection.ts'))).toBe(true);
  });

  it('still scans the malicious test fixtures and benchmark corpus', () => {
    expect(isNullVoidCode(path.join(tsRoot, 'test/fixtures/malicious.js'))).toBe(false);
    expect(isNullVoidCode(path.join(tsRoot, 'benchmark/corpus/x/index.js'))).toBe(false);
  });

  it('never trusts a scanned package by file name or by a path containing "nullvoid"', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nullvoid-pkg-'));
    try {
      for (const name of ['config.js', 'rules.js', 'scan.js', 'logger.js', 'cache.js']) {
        const file = path.join(dir, name);
        fs.writeFileSync(file, '');
        expect(isNullVoidCode(file)).toBe(false);
      }
      for (const rel of ['api/index.js', 'packages/api/x.js', 'ts/src/lib/x.js', 'ml-model/x.js']) {
        const file = path.join(dir, 'NullVoid', rel);
        fs.mkdirSync(path.dirname(file), { recursive: true });
        fs.writeFileSync(file, '');
        expect(isNullVoidCode(file)).toBe(false);
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('never matches a bare package name', () => {
    expect(isNullVoidCode('nullvoid')).toBe(false);
    expect(isNullVoidCode('config.js')).toBe(false);
  });
});

describe("built-in rules and NullVoid's own source", () => {
  // Scanning the published nullvoid package must not report the scanner's own
  // signatures as malware, without relying on an exclusion.
  it('no built-in rule matches any scanner source file', () => {
    const files = fs
      .readdirSync(libDir)
      .filter((f) => f.endsWith('.ts'))
      .map((f) => path.join(libDir, f));
    const matches = files.flatMap((file) =>
      applyRules(fs.readFileSync(file, 'utf8'), file, ENHANCED_RULES).map(
        (t) => `${path.basename(file)}: ${t.details ?? t.type}`
      )
    );
    expect(matches).toEqual([]);
  });
});

describe('published package contents', () => {
  it('ships only the build, README and LICENSE: no tests, fixtures or source', () => {
    const out = execFileSync('npm', ['pack', '--dry-run', '--json', '--ignore-scripts'], {
      cwd: tsRoot,
      encoding: 'utf8',
    });
    const [pack] = JSON.parse(out) as [{ files: { path: string }[] }];
    const unexpected = pack.files
      .map((f) => f.path)
      .filter(
        (p) =>
          !['package.json', 'README.md', 'LICENSE'].includes(p) &&
          (!p.startsWith('dist/') ||
            /(^|\/)(test|tests|__tests__|fixtures)\/|\.(test|spec)\./.test(p))
      );
    expect(unexpected).toEqual([]);
  });

  // A relative require that leaves the package works in this repository but
  // crashes every installed copy (the file is not in the tarball).
  it('no source file imports a relative path outside the package', () => {
    const srcDir = path.join(tsRoot, 'src');
    const shipped = (target: string) =>
      isInside(target, srcDir) || target === path.join(tsRoot, 'package.json');
    const walk = (dir: string): string[] =>
      fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
        const p = path.join(dir, e.name);
        return e.isDirectory() ? walk(p) : e.name.endsWith('.ts') ? [p] : [];
      });
    const importRe = /(?:from\s+|require\(\s*|import\(\s*)['"](\.{1,2}\/[^'"]+)['"]/g;
    const escaping = walk(srcDir).flatMap((file) =>
      [...fs.readFileSync(file, 'utf8').matchAll(importRe)]
        .map((m) => m[1] as string)
        .filter((spec) => !shipped(path.resolve(path.dirname(file), spec)))
        .map((spec) => `${path.relative(tsRoot, file)}: ${spec}`)
    );
    expect(escaping).toEqual([]);
  });
});

function isInside(target: string, dir: string): boolean {
  const rel = path.relative(dir, target);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

import { describe, it, expect } from '@jest/globals';
import * as fs from 'fs';
import * as path from 'path';
import { parse, JsSyntaxError, type ParseOptions } from '../../src/lib/js/parser';
import * as walk from '../../src/lib/js/walk';
import type * as N from '../../src/lib/js/ast';

/** The scanner's own option sets: module first, then script. */
const BASE: ParseOptions = {
  ecmaVersion: 'latest',
  allowHashBang: true,
  allowReturnOutsideFunction: true,
  allowAwaitOutsideFunction: true,
  locations: true,
  ranges: true,
};

type Parse = (code: string, options: ParseOptions) => unknown;

function parseLikeScanner(
  p: Parse,
  code: string
): { ast?: unknown; sourceType?: string; failed?: true } {
  try {
    return {
      ast: p(code, { ...BASE, sourceType: 'module', allowImportExportEverywhere: true }),
      sourceType: 'module',
    };
  } catch {
    try {
      return { ast: p(code, { ...BASE, sourceType: 'script' }), sourceType: 'script' };
    } catch {
      return { failed: true };
    }
  }
}

/** Plain JSON form (BigInt and RegExp values have no JSON form of their own). */
const plain = (ast: unknown): unknown =>
  JSON.parse(
    JSON.stringify(ast, (_k, v: unknown) =>
      typeof v === 'bigint' ? `bigint:${v}` : v instanceof RegExp ? `regexp:${String(v)}` : v
    )
  );

/** Order in which walk.full and walk.simple visit nodes. */
function visits(w: typeof walk, ast: N.Node): string[] {
  const seq: string[] = [];
  w.full(ast, (node, type) => seq.push(`${type ?? node.type}@${node.start}`));
  const visitors: walk.SimpleVisitors = {};
  for (const key of [
    'Identifier',
    'Literal',
    'CallExpression',
    'MemberExpression',
    'Property',
    'Expression',
    'Statement',
    'Pattern',
    'Function',
    'Class',
  ]) {
    visitors[key] = (node: N.Node) => seq.push(`simple:${key}@${node.start}`);
  }
  w.simple(ast, visitors);
  return seq;
}

// Each entry is one source text; \n is a real line break. Valid and invalid
// programs alike: the parser must accept and reject exactly what the reference does.
const SNIPPETS = [
  'a = b ? c : d => e',
  'x = async () => await y',
  'x = async(a, b)',
  'async\n(a) => a',
  'x = async a => a',
  'x = async\na => a',
  'for (async of []) ;',
  'async function f() { for await (async of []) ; }',
  'x = { async, get, set, static: 1 }',
  'x = { async a() {}, get b() { return 1 }, set c(v) {}, *d() {}, async *e() {} }',
  "x = { 'a': 1, 1: 2, 1n: 3, [k]: 4, ...r }",
  '({ a = 1 } = b)',
  '({ a = 1 })',
  '[a, ...b,] = c',
  'x = [...a, b]',
  '(a, ...b) => 1',
  '(a, ...b,) => 1',
  '(a,)',
  '((a)) => 1',
  '[(a)] = 1',
  '({ a: (b.c) } = 1)',
  'a?.[b]?.(c)',
  '(a?.b).c',
  'new a?.b',
  'a?.b`t`',
  'new.target',
  'function f() { new.target }',
  'import.meta',
  "x = import('a', { with: { type: 'json' } })",
  "import a, { b, c as d } from 'a'",
  "import { 'str' as y } from 'a'",
  "import from from 'a'",
  "import j from './a.json' with { type: 'json' }",
  'export default async function () {}',
  'export default (1, 2)',
  "export { a as 'str' } from 'b'",
  "export * as ns from 'a'",
  'export { x }',
  'let x; export { x }',
  'export const a = 1; export { a }',
  'class A { #x = 1; static #y; #m() {} get #g() { return this.#x } static { this.z = 1 } has(o) { return #x in o } }',
  'class A extends B { constructor() { super() } }',
  'class A { constructor() { super() } }',
  'class A { static = 1; async = 2; get = 3; set; static static; }',
  'class A { static\nm() {} }',
  'class A { get\n*m() {} }',
  'class A { constructor = 1 }',
  'class A { static prototype = 1 }',
  'class A { #a; #a }',
  'class A { get #a() {} set #a(v) {} }',
  'class A { m() { this.#b } }',
  'x = class { a = () => arguments }',
  'x = class { static { await } }',
  'x = class extends async () => {} {}',
  'x = class extends a() {}',
  'label: for (;;) { break label; continue label }',
  'a: { continue a }',
  'break',
  'if (a) function f() {}',
  "'use strict'; if (a) function f() {}",
  'while (a) function f() {}',
  "'use strict'; with (a) {}",
  "'use strict'; delete x",
  "'use strict'; 010",
  '010',
  "'use strict'; '\\010'",
  "function f() { 'use strict'; 010 }",
  "('use strict'); 010",
  'function f(a = 1) { "use strict" }',
  'function f(a, a) {}',
  "'use strict'; function f(a, a) {}",
  '(a, a) => 1',
  'let a; let a',
  'let a; var a',
  'function f() { let a; { var a } }',
  'try {} catch (e) { var e }',
  'try {} catch ([e]) { var e }',
  'let [let] = 1',
  'x = { __proto__: 1, __proto__: 2 }',
  '({ __proto__: 1, __proto__: 2 } = x)',
  '08.5',
  '0b101n',
  '1_000_000',
  'x = 0_1',
  '"\\u{1F600}"',
  '`a${b}c${d}e`',
  '`\\n\\r\\t${`nested ${x}`}`',
  'tag`\\unicode`',
  '`\\unicode`',
  'x = /a[/]b/gimsuyd',
  'x = /[/',
  'a\n/b/g',
  'x = y\n++z',
  'throw\nx',
  'function* g() { yield; yield 1; yield* g(); x = yield\n1 }',
  'function* g() { var yield }',
  'async function f() { var await }',
  'await 1',
  'async function f() { await x ** 2 }',
  '-a ** 2',
  'a ?? b || c',
  '(a ?? b) || c',
  "'use strict'; for (var a = 1 in b) ;",
  'for (var a = 1 in b) ;',
  'for (let of x) ;',
  'for (let.x of y) ;',
  'for (const a; ;) ;',
  'let\nx = 1',
  'let',
  'var let = 1',
  "'use strict'; let = 1",
  'switch (a) { default: default: }',
  'try {}',
  'using x = y',
  '{ using x = y }',
  'async function f() { await using x = y }',
  'for (using of y) ;',
  'a\n(b)',
  'x = () => {} ? 1 : 2',
  'x = (a) \n=> 1',
  '(a) += 1',
  '[a] += 1',
  'a() = 1',
  'new import("x")',
  'super()',
  '<!-- html comment',
  'x = 1\n--> comment',
  '#!/usr/bin/env node\nx',
  '\\u0061 = 1',
  'v\\u0061r x = 1',
  'var 𝒜 = 1',
  'x = 1\u2028y = 2',
  'x = class { #a; m() { delete this?.#a } }',
  'class A { #a; m() { x = a || #a in b } }',
  '#a in b',
  '\'use strict\'; "\\8"',
  'x = async (a = await 1) => a',
  'function* g() { x = (a = yield) => a }',
  'x = a\n=> 1',
  'eval = 1; arguments = 2',
  "'use strict'; eval = 1",
  'x = { set a(...b) {} }',
  'x = { get a(b) {} }',
];

let acorn: { parse: Parse } | undefined;
let acornWalk: typeof walk | undefined;
try {
  // Reference implementation, present as a dependency of the dev tooling (eslint, ts-node).
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  acorn = require('acorn') as { parse: Parse };
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const ref = require('acorn-walk') as {
    simple: typeof walk.simple;
    full: (node: N.Node, cb: (node: N.Node, state: unknown, type?: string) => void) => void;
  };
  // acorn-walk passes (node, state, type) to the full callback; ours passes (node, type).
  acornWalk = {
    simple: ref.simple,
    full: (node, cb) => ref.full(node, (n, _state, type) => cb(n, type)),
  } as typeof walk;
} catch {
  acorn = undefined;
}

const fixtureDir = path.join(__dirname, '..', 'fixtures');
const fixtures = (function collect(dir: string): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) return collect(full);
    return /\.(c|m)?js$/.test(e.name) ? [full] : [];
  });
})(fixtureDir);

const describeIfAcorn = acorn ? describe : describe.skip;

describeIfAcorn('JavaScript parser matches the reference (acorn)', () => {
  const cases: Array<[string, string]> = [
    ...SNIPPETS.map((code): [string, string] => [JSON.stringify(code).slice(0, 70), code]),
    ...fixtures.map((file): [string, string] => [
      path.relative(fixtureDir, file),
      fs.readFileSync(file, 'utf8'),
    ]),
  ];

  it.each(cases)('%s', (_name, code) => {
    const ours = parseLikeScanner(parse as Parse, code);
    const ref = parseLikeScanner((acorn as { parse: Parse }).parse, code);
    expect(ours.failed ?? false).toBe(ref.failed ?? false);
    expect(ours.sourceType).toBe(ref.sourceType);
    if (ref.ast) {
      expect(plain(ours.ast)).toEqual(plain(ref.ast));
      expect(visits(walk, ours.ast as N.Node)).toEqual(
        visits(acornWalk as typeof walk, ref.ast as N.Node)
      );
    }
  });
});

describe('JavaScript parser', () => {
  it('produces an ESTree program with positions', () => {
    const ast = parse('const a = 1;\nfoo(a)', {
      ecmaVersion: 'latest',
      locations: true,
      ranges: true,
    });
    expect(ast.type).toBe('Program');
    expect(ast.sourceType).toBe('script');
    expect(ast.body.map((s) => s.type)).toEqual(['VariableDeclaration', 'ExpressionStatement']);
    const call = (ast.body[1] as N.ExpressionStatement).expression as N.CallExpression;
    expect(call).toMatchObject({ type: 'CallExpression', start: 13, end: 19, range: [13, 19] });
    expect(call.loc).toEqual({ start: { line: 2, column: 0 }, end: { line: 2, column: 6 } });
  });

  it('throws a SyntaxError with the position of the problem', () => {
    let error: unknown;
    try {
      parse('let x = ;', {});
    } catch (e) {
      error = e;
    }
    expect(error).toBeInstanceOf(SyntaxError);
    expect(error).toBeInstanceOf(JsSyntaxError);
    expect(error).toMatchObject({ pos: 8, loc: { line: 1, column: 8 } });
  });

  it('tells modules from scripts', () => {
    expect(() => parse('import x from "y"', { sourceType: 'script' })).toThrow(SyntaxError);
    expect(parse('import x from "y"', { sourceType: 'module' }).body[0]?.type).toBe(
      'ImportDeclaration'
    );
    // `with` and octal literals are script-only; `await` at the top level is module-only.
    expect(() => parse('with (a) {}', { sourceType: 'module' })).toThrow(SyntaxError);
    expect(() => parse('await x', { sourceType: 'script' })).toThrow(SyntaxError);
    expect(parse('await x', { sourceType: 'module' }).body).toHaveLength(1);
  });

  it('handles input that ends mid-construct without crashing', () => {
    for (const code of [
      'let',
      'async',
      'a?.',
      '`${',
      'class A { static',
      'x = /',
      'import',
      '#!',
    ]) {
      try {
        parse(code, { allowHashBang: true });
      } catch (e) {
        expect(e).toBeInstanceOf(SyntaxError);
      }
    }
  });

  it('keeps BigInt and RegExp literal details', () => {
    const ast = parse('x = 10n; y = /a+/gi', {});
    const [first, second] = ast.body as N.ExpressionStatement[];
    const big = (first?.expression as N.AssignmentExpression).right as N.Literal;
    const re = (second?.expression as N.AssignmentExpression).right as N.Literal;
    expect(big).toMatchObject({ value: 10n, bigint: '10', raw: '10n' });
    expect(re.regex).toEqual({ pattern: 'a+', flags: 'gi' });
    expect(re.value).toBeInstanceOf(RegExp);
  });
});

describe('AST walker', () => {
  const ast = parse('function f(a, { b }) { return g(a).h + b; } const c = [1, "s"];', {
    ecmaVersion: 'latest',
  });

  it('simple: visits nodes by type, children first, skipping binding names', () => {
    // f, a, b and c are bindings; h is a non-computed property.
    const seen: string[] = [];
    walk.simple(ast, {
      Identifier: (n: N.Identifier) => seen.push(`id:${n.name}`),
      CallExpression: () => seen.push('call'),
      Literal: (n: N.Literal) => seen.push(`lit:${String(n.value)}`),
    });
    expect(seen).toEqual(['id:g', 'id:a', 'call', 'id:b', 'lit:1', 'lit:s']);
  });

  it('full: visits every node once', () => {
    const names: string[] = [];
    walk.full(ast, (n) => {
      if (n.type === 'Identifier') names.push((n as N.Identifier).name);
    });
    // Non-computed keys (the `b` key of `{ b }`, the `h` of `.h`) are not visited.
    expect(names.sort()).toEqual(['a', 'a', 'b', 'b', 'c', 'f', 'g']);
  });
});

import { describe, it, expect } from '@jest/globals';
import * as fs from 'fs';
import * as path from 'path';
import { dumpYaml, parseYaml } from '../../src/lib/yaml';

describe('yaml', () => {
  it('parses mappings, sequences, scalars and comments', () => {
    const doc = [
      '# rules',
      'name: demo # trailing comment',
      'count: 3',
      'ratio: 0.5',
      'enabled: true',
      'missing: null',
      "quoted: 'it''s # not a comment'",
      'escaped: "tab\\there"',
      'flow: [a, 1, {k: v}]',
      'items:',
      '  - one',
      '  - name: two',
      '    tags:',
      '    - x',
      'nested:',
      '  - - a',
      '    - b',
    ].join('\n');
    expect(parseYaml(doc)).toEqual({
      name: 'demo',
      count: 3,
      ratio: 0.5,
      enabled: true,
      missing: null,
      quoted: "it's # not a comment",
      escaped: 'tab\there',
      flow: ['a', 1, { k: 'v' }],
      items: ['one', { name: 'two', tags: ['x'] }],
      nested: [['a', 'b']],
    });
  });

  it('parses block scalars', () => {
    expect(parseYaml('a: |\n  line 1\n  # kept\nb: >-\n  folded\n  text\n')).toEqual({
      a: 'line 1\n# kept\n',
      b: 'folded text',
    });
  });

  it('rejects anchors, aliases, tabs and multiple documents', () => {
    expect(() => parseYaml('a: &x 1\nb: *x\n')).toThrow(/anchors/);
    expect(() => parseYaml('a:\n\t- b\n')).toThrow(/tabs/);
    expect(() => parseYaml('a: 1\n---\nb: 2\n')).toThrow(/multiple documents/);
  });

  it('round-trips values that need quoting', () => {
    const value = {
      patterns: ['eval(', 'fetch.*override', 'a: b', 'x #y', '123', 'true', "it's", ''],
      threshold: 5,
      off: false,
      empty: [],
      obj: {},
      list: [{ a: 1, b: ['c'] }],
    };
    expect(parseYaml(dumpYaml(value))).toEqual(value);
  });

  it('reads the shipped rule files', () => {
    const dir = path.resolve(__dirname, '../../../rules');
    for (const file of fs.readdirSync(dir).filter((f) => f.endsWith('.yml'))) {
      const parsed = parseYaml(fs.readFileSync(path.join(dir, file), 'utf8')) as Record<
        string,
        unknown
      >;
      expect(parsed['detection_rules']).toBeDefined();
    }
  });
});

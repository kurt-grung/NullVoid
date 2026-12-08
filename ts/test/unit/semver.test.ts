import { describe, it, expect } from '@jest/globals';
import { coerce, compare, parse, parseRange, satisfies } from '../../src/lib/semver';

const sat = (version: string, range: string): boolean => {
  const r = parseRange(range);
  if (!r) throw new Error(`invalid range ${range}`);
  return satisfies(parse(version)!, r);
};

describe('semver', () => {
  it('parses and rejects versions', () => {
    expect(parse('1.2.3-beta.1+build')).toEqual({
      major: 1,
      minor: 2,
      patch: 3,
      prerelease: ['beta', 1],
    });
    expect(parse('v1.2.3')).not.toBeNull();
    expect(parse('1.2')).toBeNull();
    expect(parse('01.2.3')).toBeNull();
  });

  it('coerces loose versions', () => {
    expect(coerce('v1.2')).toEqual({ major: 1, minor: 2, patch: 0, prerelease: [] });
    expect(coerce('abc 4.5.6 def')?.major).toBe(4);
    expect(coerce('latest')).toBeNull();
  });

  it('orders prereleases below releases', () => {
    const order = [
      '1.0.0-0',
      '1.0.0-alpha',
      '1.0.0-alpha.1',
      '1.0.0-alpha.beta',
      '1.0.0-beta.2',
      '1.0.0-beta.11',
      '1.0.0',
      '1.0.1',
    ];
    for (let i = 1; i < order.length; i++) {
      expect(compare(parse(order[i - 1]!)!, parse(order[i]!)!)).toBe(-1);
    }
  });

  it('matches comparators, partials, caret, tilde, hyphen and ||', () => {
    expect(sat('1.2.3', '>=1.2.3 <2.0.0')).toBe(true);
    expect(sat('2.0.0', '>=1.2.3 <2.0.0')).toBe(false);
    expect(sat('1.9.0', '^1.2.3')).toBe(true);
    expect(sat('0.3.0', '^0.2.3')).toBe(false);
    expect(sat('1.2.9', '~1.2.3')).toBe(true);
    expect(sat('1.3.0', '~1.2.3')).toBe(false);
    expect(sat('1.2.0-beta', '1.2.x')).toBe(true); // prereleases included
    expect(sat('2.1.0', '1.2.3 - 2.1')).toBe(true);
    expect(sat('2.2.0', '1.2.3 - 2.1')).toBe(false);
    expect(sat('3.0.0', '<1.0.0 || >=3.0.0')).toBe(true);
    expect(sat('9.9.9', '*')).toBe(true);
  });

  it('returns null for ranges it cannot parse', () => {
    expect(parseRange('not a range')).toBeNull();
    expect(parseRange('>=abc')).toBeNull();
  });
});

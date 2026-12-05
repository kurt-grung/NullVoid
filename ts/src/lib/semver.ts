/**
 * Minimal semver: parse, coerce, compare and range matching.
 * Replaces the `semver` package for what the IoC providers need. Ranges are
 * always matched with prereleases included (semver's `includePrerelease`).
 *
 * Supported range syntax: comparators (<, <=, >, >=, =), bare and partial
 * versions (1, 1.2, 1.2.x, *), caret (^), tilde (~), hyphen ranges (a - b)
 * and `||` alternatives.
 */

export interface SemVer {
  major: number;
  minor: number;
  patch: number;
  prerelease: Array<string | number>;
}

const NUM = '0|[1-9]\\d*';
const PRE_ID = '(?:0|[1-9]\\d*|\\d*[a-zA-Z-][a-zA-Z0-9-]*)';
const FULL_RE = new RegExp(
  `^v?(${NUM})\\.(${NUM})\\.(${NUM})(?:-(${PRE_ID}(?:\\.${PRE_ID})*))?(?:\\+[0-9A-Za-z-.]+)?$`
);
const PARTIAL_RE = new RegExp(
  `^v?(${NUM}|[xX*])(?:\\.(${NUM}|[xX*])(?:\\.(${NUM}|[xX*])(?:-(${PRE_ID}(?:\\.${PRE_ID})*))?(?:\\+[0-9A-Za-z-.]+)?)?)?$`
);

function parsePrerelease(pre: string | undefined): Array<string | number> {
  if (!pre) return [];
  return pre.split('.').map((id) => (/^\d+$/.test(id) ? Number(id) : id));
}

/** Parse a full version such as `1.2.3` or `v1.2.3-beta.1+build`. */
export function parse(version: string): SemVer | null {
  const m = FULL_RE.exec(version.trim());
  if (!m) return null;
  return {
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: Number(m[3]),
    prerelease: parsePrerelease(m[4]),
  };
}

/** Find the first `1`, `1.2` or `1.2.3` in a string, like `semver.coerce`. */
export function coerce(version: string): SemVer | null {
  const m = /(\d{1,16})(?:\.(\d{1,16}))?(?:\.(\d{1,16}))?/.exec(version);
  if (!m) return null;
  return {
    major: Number(m[1]),
    minor: Number(m[2] ?? 0),
    patch: Number(m[3] ?? 0),
    prerelease: [],
  };
}

/** Parse strictly, falling back to coercion. */
export function parseLoose(version: string): SemVer | null {
  return parse(version) ?? coerce(version);
}

function compareIds(a: string | number, b: string | number): number {
  if (typeof a === 'number' && typeof b === 'number') return a - b;
  if (typeof a === 'number') return -1;
  if (typeof b === 'number') return 1;
  return a < b ? -1 : a > b ? 1 : 0;
}

/** Negative, zero or positive, like `semver.compare`. */
export function compare(a: SemVer, b: SemVer): number {
  const main = a.major - b.major || a.minor - b.minor || a.patch - b.patch;
  if (main) return Math.sign(main);
  // A release sorts above its prereleases: 1.0.0-beta < 1.0.0.
  if (!a.prerelease.length && !b.prerelease.length) return 0;
  if (!a.prerelease.length) return 1;
  if (!b.prerelease.length) return -1;
  for (let i = 0; i < Math.max(a.prerelease.length, b.prerelease.length); i++) {
    const x = a.prerelease[i];
    const y = b.prerelease[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    const c = compareIds(x, y);
    if (c) return Math.sign(c);
  }
  return 0;
}

type Op = '<' | '<=' | '>' | '>=' | '=';
interface Comparator {
  op: Op;
  version: SemVer;
}

const v = (
  major: number,
  minor: number,
  patch: number,
  prerelease: Array<string | number> = []
): SemVer => ({
  major,
  minor,
  patch,
  prerelease,
});
/** The lowest version of a release line, used as an exclusive upper bound. */
const floor = (major: number, minor: number, patch: number): SemVer => v(major, minor, patch, [0]);

interface Partial {
  major?: number;
  minor?: number;
  patch?: number;
  prerelease: Array<string | number>;
}

function parsePartial(text: string): Partial | null {
  const m = PARTIAL_RE.exec(text);
  if (!m) return null;
  const n = (s: string | undefined): number | undefined =>
    s === undefined || /^[xX*]$/.test(s) ? undefined : Number(s);
  const major = n(m[1]);
  const minor = major === undefined ? undefined : n(m[2]);
  const patch = minor === undefined ? undefined : n(m[3]);
  return {
    ...(major !== undefined && { major }),
    ...(minor !== undefined && { minor }),
    ...(patch !== undefined && { patch }),
    prerelease: patch === undefined ? [] : parsePrerelease(m[4]),
  };
}

/**
 * Lower bound of a partial version. With prereleases included, `1.2` starts
 * at 1.2.0-0 so 1.2.0-beta matches; a full version is used as written.
 */
function lowerOf(p: Partial): SemVer {
  if (p.patch === undefined) return floor(p.major ?? 0, p.minor ?? 0, 0);
  return v(p.major ?? 0, p.minor ?? 0, p.patch, p.prerelease);
}

/** `1.2` → [>=1.2.0-0, <1.3.0-0]; `*` → [] (anything). */
function xRange(p: Partial): Comparator[] {
  if (p.major === undefined) return [];
  if (p.minor === undefined) {
    return [
      { op: '>=', version: lowerOf(p) },
      { op: '<', version: floor(p.major + 1, 0, 0) },
    ];
  }
  if (p.patch === undefined) {
    return [
      { op: '>=', version: lowerOf(p) },
      { op: '<', version: floor(p.major, p.minor + 1, 0) },
    ];
  }
  return [{ op: '=', version: v(p.major, p.minor, p.patch, p.prerelease) }];
}

function caret(p: Partial): Comparator[] | null {
  if (p.major === undefined) return [];
  const lower = { op: '>=' as Op, version: lowerOf(p) };
  let upper: SemVer;
  if (p.major > 0 || p.minor === undefined) upper = floor(p.major + 1, 0, 0);
  else if (p.minor > 0 || p.patch === undefined) upper = floor(0, p.minor + 1, 0);
  else upper = floor(0, 0, p.patch + 1);
  return [lower, { op: '<', version: upper }];
}

function tilde(p: Partial): Comparator[] | null {
  if (p.major === undefined) return [];
  const lower = { op: '>=' as Op, version: lowerOf(p) };
  const upper = p.minor === undefined ? floor(p.major + 1, 0, 0) : floor(p.major, p.minor + 1, 0);
  return [lower, { op: '<', version: upper }];
}

function comparator(token: string): Comparator[] | null {
  const m = /^(<=|>=|<|>|=|\^|~>?)?\s*(.+)$/.exec(token);
  if (!m) return null;
  const op = m[1] ?? '';
  const p = parsePartial(m[2] as string);
  if (!p) return null;
  if (op === '^') return caret(p);
  if (op === '~' || op === '~>') return tilde(p);
  if (op === '' || op === '=') return xRange(p);

  if (p.major === undefined) {
    // `<*` and `>*` match nothing; `<=*` and `>=*` match anything.
    return op === '<' || op === '>' ? [{ op: '<', version: floor(0, 0, 0) }] : [];
  }
  const full = p.minor !== undefined && p.patch !== undefined;
  if (full) return [{ op: op as Op, version: v(p.major, p.minor!, p.patch!, p.prerelease) }];
  const next = p.minor === undefined ? floor(p.major + 1, 0, 0) : floor(p.major, p.minor + 1, 0);
  switch (op) {
    case '<':
      return [{ op: '<', version: lowerOf(p) }];
    case '<=':
      return [{ op: '<', version: next }];
    case '>':
      return [{ op: '>=', version: next }];
    default:
      return [{ op: '>=', version: lowerOf(p) }];
  }
}

function hyphen(from: string, to: string): Comparator[] | null {
  const a = parsePartial(from);
  const b = parsePartial(to);
  if (!a || !b) return null;
  const out: Comparator[] = [];
  if (a.major !== undefined) {
    // As in semver with includePrerelease, `1.2.3 - 2` starts at 1.2.3-0.
    const lower = lowerOf(a);
    out.push({
      op: '>=',
      version: lower.prerelease.length ? lower : { ...lower, prerelease: [0] },
    });
  }
  if (b.major !== undefined) {
    if (b.minor === undefined) out.push({ op: '<', version: floor(b.major + 1, 0, 0) });
    else if (b.patch === undefined) out.push({ op: '<', version: floor(b.major, b.minor + 1, 0) });
    else out.push({ op: '<=', version: v(b.major, b.minor, b.patch, b.prerelease) });
  }
  return out;
}

/** Parse a range into OR-ed sets of AND-ed comparators, or null if invalid. */
export function parseRange(range: string): Comparator[][] | null {
  const sets: Comparator[][] = [];
  for (const raw of range.split('||')) {
    const part = raw.trim().replace(/(<=|>=|<|>|=|\^|~>?)\s+/g, '$1');
    const h = /^(\S+)\s+-\s+(\S+)$/.exec(part);
    if (h) {
      const c = hyphen(h[1] as string, h[2] as string);
      if (!c) return null;
      sets.push(c);
      continue;
    }
    const set: Comparator[] = [];
    for (const token of part ? part.split(/\s+/) : []) {
      const c = comparator(token);
      if (!c) return null;
      set.push(...c);
    }
    sets.push(set);
  }
  return sets;
}

function test(c: Comparator, version: SemVer): boolean {
  const d = compare(version, c.version);
  switch (c.op) {
    case '<':
      return d < 0;
    case '<=':
      return d <= 0;
    case '>':
      return d > 0;
    case '>=':
      return d >= 0;
    default:
      return d === 0;
  }
}

/** True if `version` satisfies the parsed range. */
export function satisfies(version: SemVer, range: Comparator[][]): boolean {
  return range.some((set) => set.every((c) => test(c, version)));
}

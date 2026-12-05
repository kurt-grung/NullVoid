/**
 * Tokenizer for NullVoid's JavaScript parser.
 *
 * It reads one token at a time on demand. The parser decides the few
 * context-dependent cases: whether `/` starts a regular expression and where
 * template literal text resumes after `${ ... }`.
 */

export type TokenType =
  | 'name'
  | 'privateId'
  | 'num'
  | 'bigint'
  | 'string'
  | 'regexp'
  | 'template'
  | 'punc'
  | 'eof';

export interface Token {
  type: TokenType;
  /** Punctuator text, decoded name, cooked string, or literal value. */
  value: unknown;
  start: number;
  end: number;
  /** A line terminator appears between the previous token and this one. */
  nlBefore: boolean;
  /** Name token written with \u escapes (cannot act as a keyword). */
  escaped?: boolean;
  /** Template chunk: text ends the literal (followed by a backtick). */
  tail?: boolean;
  /** Template chunk: cooked value (null when an escape is invalid). */
  cooked?: string | null;
  /** Template chunk: the chunk has an invalid escape. */
  invalidEscape?: boolean;
  /** Number or string uses legacy octal syntax (rejected in strict code). */
  legacyOctal?: boolean;
  /** Regular expression parts. */
  regex?: { pattern: string; flags: string };
}

export class JsSyntaxError extends SyntaxError {
  readonly pos: number;
  readonly loc: { line: number; column: number };
  readonly raisedAt: number;

  constructor(message: string, pos: number, loc: { line: number; column: number }) {
    super(`${message} (${loc.line}:${loc.column})`);
    this.name = 'SyntaxError';
    this.pos = pos;
    this.raisedAt = pos;
    this.loc = loc;
  }
}

const ID_START = /[\p{ID_Start}$_]/u;
const ID_CONTINUE = /[\p{ID_Continue}$‌‍]/u;

export function isIdentifierStart(cp: number): boolean {
  if (!(cp >= 0)) return false; // NaN: past the end of the input
  if (cp < 128) {
    return (cp >= 65 && cp <= 90) || (cp >= 97 && cp <= 122) || cp === 36 || cp === 95;
  }
  return ID_START.test(String.fromCodePoint(cp));
}

export function isIdentifierChar(cp: number): boolean {
  if (!(cp >= 0)) return false; // NaN: past the end of the input
  if (cp < 128) {
    return (
      (cp >= 65 && cp <= 90) ||
      (cp >= 97 && cp <= 122) ||
      (cp >= 48 && cp <= 57) ||
      cp === 36 ||
      cp === 95
    );
  }
  return ID_CONTINUE.test(String.fromCodePoint(cp));
}

export function isLineTerminator(ch: number): boolean {
  return ch === 10 || ch === 13 || ch === 0x2028 || ch === 0x2029;
}

function isWhitespace(ch: number): boolean {
  return (
    ch === 32 ||
    ch === 9 ||
    ch === 11 ||
    ch === 12 ||
    ch === 0xa0 ||
    ch === 0xfeff ||
    (ch > 127 && /\p{Zs}/u.test(String.fromCharCode(ch)))
  );
}

/** Punctuators, longest first within each leading character. */
const PUNCTUATORS = [
  '>>>=',
  '...',
  '===',
  '!==',
  '**=',
  '<<=',
  '>>=',
  '>>>',
  '&&=',
  '||=',
  '??=',
  '=>',
  '==',
  '!=',
  '<=',
  '>=',
  '&&',
  '||',
  '??',
  '?.',
  '++',
  '--',
  '+=',
  '-=',
  '*=',
  '/=',
  '%=',
  '&=',
  '|=',
  '^=',
  '<<',
  '>>',
  '**',
  '{',
  '}',
  '(',
  ')',
  '[',
  ']',
  ';',
  ',',
  '<',
  '>',
  '+',
  '-',
  '*',
  '/',
  '%',
  '&',
  '|',
  '^',
  '!',
  '~',
  '?',
  ':',
  '=',
  '.',
  '@',
  '`',
];
const PUNCTUATORS_BY_CHAR = new Map<string, string[]>();
for (const p of PUNCTUATORS) {
  const list = PUNCTUATORS_BY_CHAR.get(p[0] as string) ?? [];
  list.push(p);
  PUNCTUATORS_BY_CHAR.set(p[0] as string, list);
}

export interface TokenizerState {
  pos: number;
  token: Token;
  lastTokEnd: number;
  lastTokStart: number;
}

export class Tokenizer {
  readonly input: string;
  pos = 0;
  /** In module code HTML-like comments are not comments. */
  readonly module: boolean;
  private lineStarts: number[] | null = null;

  constructor(input: string, module: boolean) {
    this.input = input;
    this.module = module;
  }

  // --- positions ---------------------------------------------------------------

  /** Line (1-based) and column (0-based) of an offset. */
  position(offset: number): { line: number; column: number } {
    if (!this.lineStarts) {
      const starts = [0];
      const s = this.input;
      for (let i = 0; i < s.length; i++) {
        const ch = s.charCodeAt(i);
        if (ch === 13 && s.charCodeAt(i + 1) === 10) {
          starts.push(i + 2);
          i++;
        } else if (isLineTerminator(ch)) {
          starts.push(i + 1);
        }
      }
      this.lineStarts = starts;
    }
    const starts = this.lineStarts;
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if ((starts[mid] as number) <= offset) lo = mid;
      else hi = mid - 1;
    }
    return { line: lo + 1, column: offset - (starts[lo] as number) };
  }

  raise(pos: number, message: string): never {
    throw new JsSyntaxError(message, pos, this.position(pos));
  }

  private codePointAt(pos: number): number {
    const cp = this.input.codePointAt(pos);
    return cp === undefined ? -1 : cp;
  }

  // --- whitespace and comments -------------------------------------------------

  /** Skip a `#!` line at the very start of the input. */
  skipHashBang(): void {
    if (this.pos === 0 && this.input.startsWith('#!')) this.skipLineComment(2);
  }

  private skipLineComment(skip: number): void {
    this.pos += skip;
    while (this.pos < this.input.length && !isLineTerminator(this.input.charCodeAt(this.pos))) {
      this.pos++;
    }
  }

  /** Skip whitespace and comments; returns true if a line terminator was crossed. */
  private skipSpace(lineStart: boolean): boolean {
    const s = this.input;
    let newline = false;
    let atLineStart = lineStart;
    while (this.pos < s.length) {
      const ch = s.charCodeAt(this.pos);
      if (isLineTerminator(ch)) {
        this.pos++;
        newline = true;
        atLineStart = true;
      } else if (isWhitespace(ch)) {
        this.pos++;
      } else if (ch === 47 && s.charCodeAt(this.pos + 1) === 47) {
        this.skipLineComment(2);
      } else if (ch === 47 && s.charCodeAt(this.pos + 1) === 42) {
        const end = s.indexOf('*/', this.pos + 2);
        if (end === -1) this.raise(this.pos, 'Unterminated comment');
        for (let i = this.pos + 2; i < end; i++) {
          if (isLineTerminator(s.charCodeAt(i))) {
            newline = true;
            atLineStart = true;
          }
        }
        this.pos = end + 2;
      } else if (!this.module && ch === 60 && s.startsWith('<!--', this.pos)) {
        this.skipLineComment(4);
      } else if (!this.module && atLineStart && ch === 45 && s.startsWith('-->', this.pos)) {
        this.skipLineComment(3);
      } else {
        break;
      }
    }
    return newline;
  }

  // --- main entry ----------------------------------------------------------------

  /** Read the next token starting at `this.pos`. */
  next(prevEnd = 0): Token {
    void prevEnd;
    const nlBefore = this.skipSpace(this.pos === 0);
    const start = this.pos;
    const s = this.input;
    if (start >= s.length) return { type: 'eof', value: undefined, start, end: start, nlBefore };

    const ch = s.charCodeAt(start);
    const cp = this.codePointAt(start);

    if (isIdentifierStart(cp) || ch === 92) {
      const { name, escaped } = this.readWord();
      return { type: 'name', value: name, start, end: this.pos, nlBefore, escaped };
    }
    if (ch === 35) {
      // #name
      this.pos++;
      const next = this.codePointAt(this.pos);
      if (!(isIdentifierStart(next) || next === 92)) this.raise(start, 'Unexpected character "#"');
      const { name } = this.readWord();
      return { type: 'privateId', value: name, start, end: this.pos, nlBefore };
    }
    if (ch >= 48 && ch <= 57) return this.readNumber(start, nlBefore);
    if (ch === 46 && s.charCodeAt(start + 1) >= 48 && s.charCodeAt(start + 1) <= 57) {
      return this.readNumber(start, nlBefore);
    }
    if (ch === 34 || ch === 39) return this.readString(start, ch, nlBefore);

    const candidates = PUNCTUATORS_BY_CHAR.get(s[start] as string);
    if (candidates) {
      for (const p of candidates) {
        if (s.startsWith(p, start)) {
          // `?.` followed by a digit is `?` then a number (a ? .5 : 1).
          if (p === '?.') {
            const d = s.charCodeAt(start + 2);
            if (d >= 48 && d <= 57) continue;
          }
          this.pos = start + p.length;
          return { type: 'punc', value: p, start, end: this.pos, nlBefore };
        }
      }
    }
    this.raise(start, `Unexpected character "${String.fromCodePoint(cp)}"`);
  }

  // --- names -----------------------------------------------------------------------

  private readUnicodeEscape(): number {
    // at "\u"
    const s = this.input;
    if (s.charCodeAt(this.pos + 1) !== 117)
      this.raise(this.pos, 'Expecting Unicode escape sequence \\uXXXX');
    this.pos += 2;
    return this.readCodePointDigits();
  }

  /** After `\u`: `XXXX` or `{X...}`. */
  private readCodePointDigits(): number {
    const s = this.input;
    if (s.charCodeAt(this.pos) === 123) {
      const close = s.indexOf('}', this.pos);
      const hex = close === -1 ? '' : s.slice(this.pos + 1, close);
      if (!/^[0-9a-fA-F]+$/.test(hex)) this.raise(this.pos, 'Bad character escape sequence');
      const cp = parseInt(hex, 16);
      if (cp > 0x10ffff) this.raise(this.pos, 'Code point out of bounds');
      this.pos = close + 1;
      return cp;
    }
    const hex = s.slice(this.pos, this.pos + 4);
    if (!/^[0-9a-fA-F]{4}$/.test(hex)) this.raise(this.pos, 'Bad character escape sequence');
    this.pos += 4;
    return parseInt(hex, 16);
  }

  private readWord(): { name: string; escaped: boolean } {
    const s = this.input;
    let name = '';
    let escaped = false;
    let first = true;
    let chunkStart = this.pos;
    while (this.pos < s.length) {
      const cp = this.codePointAt(this.pos);
      if (cp === 92) {
        name += s.slice(chunkStart, this.pos);
        const escStart = this.pos;
        const c = this.readUnicodeEscape();
        if (!(first ? isIdentifierStart(c) : isIdentifierChar(c)))
          this.raise(escStart, 'Invalid Unicode escape');
        name += String.fromCodePoint(c);
        escaped = true;
        chunkStart = this.pos;
      } else if (first ? isIdentifierStart(cp) : isIdentifierChar(cp)) {
        this.pos += cp > 0xffff ? 2 : 1;
      } else {
        break;
      }
      first = false;
    }
    name += s.slice(chunkStart, this.pos);
    return { name, escaped };
  }

  // --- numbers ---------------------------------------------------------------------

  private readDigits(
    start: number,
    valid: (ch: number) => boolean,
    allowSeparators: boolean
  ): string {
    const s = this.input;
    let lastWasSep = false;
    let count = 0;
    while (this.pos < s.length) {
      const ch = s.charCodeAt(this.pos);
      if (ch === 95 && allowSeparators) {
        if (count === 0 || lastWasSep)
          this.raise(this.pos, 'Numeric separators are not allowed here');
        lastWasSep = true;
        this.pos++;
        continue;
      }
      if (!valid(ch)) break;
      lastWasSep = false;
      count++;
      this.pos++;
    }
    if (lastWasSep)
      this.raise(this.pos - 1, 'Numeric separator is not allowed at the last of digits');
    return s.slice(start, this.pos);
  }

  private readNumber(start: number, nlBefore: boolean): Token {
    const s = this.input;
    const isDec = (c: number) => c >= 48 && c <= 57;
    const ch = s.charCodeAt(start);
    const next = s.charCodeAt(start + 1) | 32;
    this.pos = start;

    // 0x / 0o / 0b
    if (ch === 48 && (next === 120 || next === 111 || next === 98)) {
      const radix = next === 120 ? 16 : next === 111 ? 8 : 2;
      const valid =
        radix === 16
          ? (c: number) => isDec(c) || ((c | 32) >= 97 && (c | 32) <= 102)
          : radix === 8
            ? (c: number) => c >= 48 && c <= 55
            : (c: number) => c === 48 || c === 49;
      this.pos += 2;
      const digitsStart = this.pos;
      this.readDigits(digitsStart, valid, true);
      if (this.pos === digitsStart) this.raise(start, `Expected number in radix ${radix}`);
      const text = s.slice(start, this.pos).replace(/_/g, '');
      if (s.charCodeAt(this.pos) === 110) {
        this.pos++;
        this.checkAfterNumber();
        return { type: 'bigint', value: BigInt(text), start, end: this.pos, nlBefore };
      }
      this.checkAfterNumber();
      return { type: 'num', value: Number(text), start, end: this.pos, nlBefore };
    }

    // Legacy octal (017) and decimal-looking legacy numbers (08, 09.5).
    if (ch === 48 && isDec(s.charCodeAt(start + 1))) {
      let i = start + 1;
      while (isDec(s.charCodeAt(i))) i++;
      const digits = s.slice(start + 1, i);
      if (/^[0-7]+$/.test(digits)) {
        this.pos = i;
        if (s.charCodeAt(this.pos) === 110) this.raise(start, 'Invalid BigInt literal');
        this.checkAfterNumber();
        return {
          type: 'num',
          value: parseInt(digits, 8),
          start,
          end: this.pos,
          nlBefore,
          legacyOctal: true,
        };
      }
      // 08, 09: decimal, may have a fraction or exponent; no separators.
      this.pos = i;
      if (s.charCodeAt(this.pos) === 46) {
        this.pos++;
        while (isDec(s.charCodeAt(this.pos))) this.pos++;
      }
      this.readExponent(false);
      if (s.charCodeAt(this.pos) === 110) this.raise(start, 'Invalid BigInt literal');
      this.checkAfterNumber();
      return {
        type: 'num',
        value: Number(s.slice(start, this.pos)),
        start,
        end: this.pos,
        nlBefore,
        legacyOctal: true,
      };
    }

    if (ch === 48 && s.charCodeAt(start + 1) === 95) {
      this.raise(start + 1, 'Numeric separator is not allowed in legacy octal numeric literals');
    }
    let isInteger = true;
    if (ch !== 46) this.readDigits(start, isDec, true);
    if (s.charCodeAt(this.pos) === 110 && ch !== 46) {
      const text = s.slice(start, this.pos).replace(/_/g, '');
      this.pos++;
      this.checkAfterNumber();
      return { type: 'bigint', value: BigInt(text), start, end: this.pos, nlBefore };
    }
    if (s.charCodeAt(this.pos) === 46) {
      isInteger = false;
      this.pos++;
      if (s.charCodeAt(this.pos) === 95)
        this.raise(this.pos, 'Numeric separator is not allowed here');
      this.readDigits(this.pos, isDec, true);
    }
    if (this.readExponent(true)) isInteger = false;
    if (s.charCodeAt(this.pos) === 110) {
      this.raise(start, isInteger ? 'Invalid BigInt literal' : 'Invalid BigInt literal');
    }
    this.checkAfterNumber();
    const text = s.slice(start, this.pos).replace(/_/g, '');
    return { type: 'num', value: Number(text), start, end: this.pos, nlBefore };
  }

  private readExponent(allowSeparators: boolean): boolean {
    const s = this.input;
    if ((s.charCodeAt(this.pos) | 32) !== 101) return false;
    this.pos++;
    const sign = s.charCodeAt(this.pos);
    if (sign === 43 || sign === 45) this.pos++;
    const digitsStart = this.pos;
    this.readDigits(digitsStart, (c) => c >= 48 && c <= 57, allowSeparators);
    if (this.pos === digitsStart) this.raise(digitsStart, 'Invalid number');
    return true;
  }

  private checkAfterNumber(): void {
    const cp = this.codePointAt(this.pos);
    if (isIdentifierStart(cp) || cp === 92 || (cp >= 48 && cp <= 57)) {
      this.raise(this.pos, 'Identifier directly after number');
    }
  }

  // --- strings -----------------------------------------------------------------------

  /**
   * Read one escape sequence after the backslash. Returns the cooked text, or
   * null for an escape that is invalid in a template (when `inTemplate`).
   */
  private readEscape(inTemplate: boolean, octal: { seen: boolean }): string | null {
    const s = this.input;
    const ch = s.charCodeAt(this.pos);
    this.pos++;
    switch (ch) {
      case 110:
        return '\n';
      case 114:
        return '\r';
      case 120: {
        const hex = s.slice(this.pos, this.pos + 2);
        if (!/^[0-9a-fA-F]{2}$/.test(hex)) {
          if (inTemplate) return null;
          this.raise(this.pos - 2, 'Bad character escape sequence');
        }
        this.pos += 2;
        return String.fromCharCode(parseInt(hex, 16));
      }
      case 117: {
        if (inTemplate) {
          const save = this.pos;
          try {
            return String.fromCodePoint(this.readCodePointDigits());
          } catch {
            this.pos = save;
            return null;
          }
        }
        return String.fromCodePoint(this.readCodePointDigits());
      }
      case 116:
        return '\t';
      case 98:
        return '\b';
      case 118:
        return '\u000b';
      case 102:
        return '\f';
      case 13:
        if (s.charCodeAt(this.pos) === 10) this.pos++;
        return '';
      case 10:
      case 0x2028:
      case 0x2029:
        return '';
      case 56:
      case 57:
        // \8 and \9
        if (inTemplate) return null;
        octal.seen = true;
        return String.fromCharCode(ch);
      default:
        if (ch >= 48 && ch <= 55) {
          // \0 not followed by a digit is the NUL character.
          const next = s.charCodeAt(this.pos);
          if (ch === 48 && !(next >= 48 && next <= 57)) return '\0';
          if (inTemplate) return null;
          let digits = String.fromCharCode(ch);
          const max = ch <= 51 ? 3 : 2;
          while (digits.length < max) {
            const d = s.charCodeAt(this.pos);
            if (d < 48 || d > 55) break;
            digits += String.fromCharCode(d);
            this.pos++;
          }
          octal.seen = true;
          return String.fromCharCode(parseInt(digits, 8));
        }
        return String.fromCharCode(ch);
    }
  }

  private readString(start: number, quote: number, nlBefore: boolean): Token {
    const s = this.input;
    this.pos = start + 1;
    let out = '';
    let chunk = this.pos;
    const octal = { seen: false };
    for (;;) {
      if (this.pos >= s.length) this.raise(start, 'Unterminated string constant');
      const ch = s.charCodeAt(this.pos);
      if (ch === quote) break;
      if (ch === 92) {
        out += s.slice(chunk, this.pos);
        this.pos++;
        out += this.readEscape(false, octal) as string;
        chunk = this.pos;
      } else if (ch === 10 || ch === 13) {
        this.raise(start, 'Unterminated string constant');
      } else {
        this.pos++;
      }
    }
    out += s.slice(chunk, this.pos);
    this.pos++;
    return { type: 'string', value: out, start, end: this.pos, nlBefore, legacyOctal: octal.seen };
  }

  // --- templates -----------------------------------------------------------------------

  /** Read template text starting at `start` (just after a backtick or `}`). */
  readTemplateChunk(start: number): Token {
    const s = this.input;
    this.pos = start;
    let cooked: string | null = '';
    let chunk = start;
    let invalid = false;
    const octal = { seen: false };
    for (;;) {
      if (this.pos >= s.length) this.raise(start, 'Unterminated template');
      const ch = s.charCodeAt(this.pos);
      if (ch === 96 || (ch === 36 && s.charCodeAt(this.pos + 1) === 123)) {
        if (cooked !== null) cooked += s.slice(chunk, this.pos);
        const end = this.pos;
        const tail = ch === 96;
        return {
          type: 'template',
          value: cooked,
          cooked,
          start,
          end,
          nlBefore: false,
          tail,
          invalidEscape: invalid,
        };
      }
      if (ch === 92) {
        if (cooked !== null) cooked += s.slice(chunk, this.pos);
        this.pos++;
        const esc = this.readEscape(true, octal);
        if (esc === null) {
          invalid = true;
          cooked = null;
          // Skip the rest of the bad escape: everything up to the next
          // backtick, `${` or backslash stays raw text.
        } else if (cooked !== null) {
          cooked += esc;
        }
        chunk = this.pos;
      } else if (ch === 13) {
        // CR and CRLF are normalised to LF in the cooked value.
        if (cooked !== null) cooked += s.slice(chunk, this.pos) + '\n';
        this.pos += s.charCodeAt(this.pos + 1) === 10 ? 2 : 1;
        chunk = this.pos;
      } else {
        this.pos++;
      }
    }
  }

  // --- regular expressions ---------------------------------------------------------------

  /** Read a regular expression literal starting at `start` (the opening slash). */
  readRegexp(start: number, nlBefore: boolean): Token {
    const s = this.input;
    this.pos = start + 1;
    let inClass = false;
    for (;;) {
      if (this.pos >= s.length) this.raise(start, 'Unterminated regular expression');
      const ch = s.charCodeAt(this.pos);
      if (isLineTerminator(ch)) this.raise(start, 'Unterminated regular expression');
      if (ch === 92) {
        this.pos++;
        if (isLineTerminator(s.charCodeAt(this.pos)))
          this.raise(start, 'Unterminated regular expression');
        this.pos++;
        continue;
      }
      if (ch === 91) inClass = true;
      else if (ch === 93 && inClass) inClass = false;
      else if (ch === 47 && !inClass) break;
      this.pos++;
    }
    const pattern = s.slice(start + 1, this.pos);
    this.pos++;
    const flagsStart = this.pos;
    while (this.pos < s.length && isIdentifierChar(this.codePointAt(this.pos))) this.pos++;
    const flags = s.slice(flagsStart, this.pos);
    if (s.charCodeAt(this.pos) === 92) this.raise(this.pos, 'Invalid regular expression flag');
    if (
      !/^[dgimsuyv]*$/.test(flags) ||
      new Set(flags).size !== flags.length ||
      (flags.includes('u') && flags.includes('v'))
    ) {
      this.raise(flagsStart, 'Invalid regular expression flag');
    }
    let value: RegExp | null = null;
    try {
      value = new RegExp(pattern, flags);
    } catch (error) {
      this.raise(start, `Invalid regular expression: /${pattern}/: ${(error as Error).message}`);
    }
    return {
      type: 'regexp',
      value,
      start,
      end: this.pos,
      nlBefore,
      regex: { pattern, flags },
    };
  }
}

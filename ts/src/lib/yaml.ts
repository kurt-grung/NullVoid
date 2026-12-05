/**
 * Minimal YAML subset for rules files. Replaces `js-yaml`.
 *
 * Supported: block mappings and sequences (indentation based), `# comments`,
 * plain / 'single' / "double" quoted scalars, flow sequences and mappings on
 * one line ([a, b], {k: v}), `|` and `>` block scalars, and JSON-schema
 * scalar types (null, true/false, numbers). Anchors, aliases, tags and
 * multi-document streams are rejected with an error rather than guessed at.
 */

type Value = null | boolean | number | string | Value[] | { [key: string]: Value };

interface Line {
  indent: number;
  text: string;
  /** 1-based line number for error messages. */
  no: number;
}

export class YamlError extends Error {
  constructor(message: string, line?: number) {
    super(line ? `YAML line ${line}: ${message}` : `YAML: ${message}`);
    this.name = 'YamlError';
  }
}

/** Remove a trailing comment that is outside quotes. */
function stripComment(text: string): string {
  let quote: string | null = null;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quote) {
      if (c === '\\' && quote === '"') i++;
      else if (c === quote) {
        if (quote === "'" && text[i + 1] === "'") i++;
        else quote = null;
      }
    } else if (c === '"' || c === "'") {
      if (i === 0 || /[\s:[{,-]/.test(text[i - 1] as string)) quote = c;
    } else if (c === '#' && (i === 0 || /\s/.test(text[i - 1] as string))) {
      return text.slice(0, i).trimEnd();
    }
  }
  return text.trimEnd();
}

function parseDoubleQuoted(s: string, no: number): string {
  try {
    return JSON.parse(s.replace(/\\'/g, "'")) as string;
  } catch {
    throw new YamlError(`invalid double-quoted string ${s}`, no);
  }
}

/** Parse a scalar with JSON-schema typing. */
function parseScalar(raw: string, no: number): Value {
  const s = raw.trim();
  if (s === '') return null;
  if (s.startsWith('"')) return parseDoubleQuoted(s, no);
  if (s.startsWith("'")) {
    if (!s.endsWith("'") || s.length < 2) throw new YamlError(`unterminated string ${s}`, no);
    return s.slice(1, -1).replace(/''/g, "'");
  }
  if (s.startsWith('[') || s.startsWith('{')) return parseFlow(s, no);
  if (/^[&*!]/.test(s))
    throw new YamlError(`anchors, aliases and tags are not supported: ${s}`, no);
  if (/^(null|Null|NULL|~)$/.test(s)) return null;
  if (/^(true|True|TRUE)$/.test(s)) return true;
  if (/^(false|False|FALSE)$/.test(s)) return false;
  if (/^[-+]?\d+(\.\d+)?([eE][-+]?\d+)?$/.test(s)) return Number(s);
  if (/^[-+]?\.\d+([eE][-+]?\d+)?$/.test(s)) return Number(s);
  return s;
}

/** Split a flow collection's body on top-level commas. */
function splitFlow(body: string, no: number): string[] {
  const parts: string[] = [];
  let depth = 0;
  let quote: string | null = null;
  let start = 0;
  for (let i = 0; i < body.length; i++) {
    const c = body[i];
    if (quote) {
      if (c === '\\' && quote === '"') i++;
      else if (c === quote) quote = null;
    } else if (c === '"' || c === "'") quote = c;
    else if (c === '[' || c === '{') depth++;
    else if (c === ']' || c === '}') depth--;
    else if (c === ',' && depth === 0) {
      parts.push(body.slice(start, i));
      start = i + 1;
    }
  }
  if (quote || depth !== 0) throw new YamlError('unbalanced flow collection', no);
  const last = body.slice(start);
  if (last.trim() !== '') parts.push(last);
  return parts.map((p) => p.trim());
}

/** Index of the `: ` (or trailing `:`) that separates a key from its value. */
function keySeparator(text: string): number {
  let quote: string | null = null;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quote) {
      if (c === '\\' && quote === '"') i++;
      else if (c === quote) quote = null;
    } else if ((c === '"' || c === "'") && i === 0) quote = c;
    else if (c === ':' && (i === text.length - 1 || /\s/.test(text[i + 1] as string))) return i;
  }
  return -1;
}

function parseKey(raw: string, no: number): string {
  const k = parseScalar(raw, no);
  return k === null ? 'null' : String(k);
}

function parseFlow(s: string, no: number): Value {
  const open = s[0];
  const close = open === '[' ? ']' : '}';
  if (!s.endsWith(close)) throw new YamlError(`unterminated flow collection ${s}`, no);
  const items = splitFlow(s.slice(1, -1), no);
  if (open === '[') return items.map((item) => parseScalar(item, no));
  const obj: Record<string, Value> = {};
  for (const item of items) {
    const sep = keySeparator(item);
    if (sep === -1) throw new YamlError(`expected key: value in ${s}`, no);
    obj[parseKey(item.slice(0, sep), no)] = parseScalar(item.slice(sep + 1), no);
  }
  return obj;
}

class Parser {
  private pos = 0;

  constructor(
    private readonly lines: Line[],
    private readonly raw: string[]
  ) {}

  parseDocument(): Value {
    if (this.lines.length === 0) return null;
    const first = this.lines[0] as Line;
    const value = this.parseNode(first.indent);
    if (this.pos < this.lines.length) {
      const l = this.lines[this.pos] as Line;
      throw new YamlError('unexpected indentation', l.no);
    }
    return value;
  }

  private peek(): Line | undefined {
    return this.lines[this.pos];
  }

  private parseNode(indent: number): Value {
    const line = this.peek();
    if (!line || line.indent < indent) return null;
    if (line.text === '-' || line.text.startsWith('- ')) return this.parseSequence(line.indent);
    if (keySeparator(line.text) !== -1) return this.parseMapping(line.indent);
    this.pos++;
    return parseScalar(line.text, line.no);
  }

  private parseSequence(indent: number): Value[] {
    const out: Value[] = [];
    let line = this.peek();
    while (line && line.indent === indent && (line.text === '-' || line.text.startsWith('- '))) {
      const rest = line.text.slice(1).trim();
      this.pos++;
      if (rest === '') {
        out.push(this.parseChild(indent));
      } else if (
        rest === '-' ||
        rest.startsWith('- ') ||
        (keySeparator(rest) !== -1 && !/^["'[{]/.test(rest))
      ) {
        // "- key: value" or "- - item" starts a node indented past the dash.
        const childIndent = indent + (line.text.length - line.text.slice(1).trimStart().length);
        this.lines.splice(this.pos, 0, { indent: childIndent, text: rest, no: line.no });
        out.push(this.parseNode(childIndent));
      } else {
        out.push(this.parseValue(rest, line, indent));
      }
      line = this.peek();
    }
    return out;
  }

  private parseMapping(indent: number): Record<string, Value> {
    const out: Record<string, Value> = {};
    let line = this.peek();
    while (line && line.indent === indent) {
      const sep = keySeparator(line.text);
      if (sep === -1) throw new YamlError(`expected key: value, got "${line.text}"`, line.no);
      const key = parseKey(line.text.slice(0, sep), line.no);
      const rest = line.text.slice(sep + 1).trim();
      this.pos++;
      out[key] = rest === '' ? this.parseChild(indent, true) : this.parseValue(rest, line, indent);
      line = this.peek();
    }
    return out;
  }

  /** Value on the following, more indented lines (or null if there are none). */
  private parseChild(indent: number, allowSameIndentSequence = false): Value {
    const next = this.peek();
    if (!next) return null;
    if (next.indent > indent) return this.parseNode(next.indent);
    // YAML allows a mapping value's sequence at the same indentation as the key.
    if (allowSameIndentSequence && next.indent === indent && next.text.startsWith('- ')) {
      return this.parseSequence(indent);
    }
    return null;
  }

  private parseValue(rest: string, line: Line, indent: number): Value {
    const block = /^([|>])([-+]?)$/.exec(rest);
    if (block) return this.parseBlockScalar(block[1] as string, block[2] as string, line, indent);
    return parseScalar(rest, line.no);
  }

  /** `|` keeps newlines, `>` folds them; `-` strips the final newline, `+` keeps all. */
  private parseBlockScalar(style: string, chomp: string, line: Line, indent: number): string {
    // Block scalars are read from the raw text: their content can contain '#'.
    const body: string[] = [];
    let rawIndex = line.no; // raw[] is 0-based, so this is the line after the header
    let blockIndent = -1;
    while (rawIndex < this.raw.length) {
      const text = this.raw[rawIndex] as string;
      const ind = text.length - text.trimStart().length;
      if (text.trim() !== '') {
        if (blockIndent === -1) blockIndent = ind;
        if (ind < blockIndent || ind <= indent) break;
      }
      body.push(text.trim() === '' ? '' : text.slice(blockIndent));
      rawIndex++;
    }
    while (this.peek() && (this.peek() as Line).no <= rawIndex) this.pos++;

    let trailing = 0;
    while (body.length && body[body.length - 1] === '') {
      body.pop();
      trailing++;
    }
    let text =
      style === '|'
        ? body.join('\n')
        : body.reduce(
            (acc, l, i) =>
              i === 0 ? l : l === '' ? `${acc}\n` : `${acc}${acc.endsWith('\n') ? '' : ' '}${l}`,
            ''
          );
    if (chomp === '+') text += '\n'.repeat(trailing + 1);
    else if (chomp !== '-' && body.length) text += '\n';
    return text;
  }
}

/** Parse a YAML document (subset) into plain JSON values. */
export function parseYaml(content: string): unknown {
  const raw = content.replace(/^\uFEFF/, '').split(/\r?\n/);
  const lines: Line[] = [];
  raw.forEach((text, i) => {
    if (/^\s*\t/.test(text)) throw new YamlError('tabs are not allowed for indentation', i + 1);
    if (/^(---|\.\.\.)(\s|$)/.test(text)) {
      if (lines.length) throw new YamlError('multiple documents are not supported', i + 1);
      return;
    }
    const stripped = stripComment(text);
    if (stripped.trim() === '') return;
    lines.push({
      indent: stripped.length - stripped.trimStart().length,
      text: stripped.trim(),
      no: i + 1,
    });
  });
  return new Parser(lines, raw).parseDocument();
}

const PLAIN_SAFE = /^[A-Za-z_/.][\w .\-/()*?+$^\\|]*$/;

function dumpScalar(value: null | boolean | number | string): string {
  if (value === null) return 'null';
  if (typeof value !== 'string') return String(value);
  const reserved = /^(null|Null|NULL|~|true|True|TRUE|false|False|FALSE)$/.test(value);
  const numeric = /^[-+]?(\.?\d)/.test(value);
  if (
    !reserved &&
    !numeric &&
    PLAIN_SAFE.test(value) &&
    !/\s$/.test(value) &&
    !/: | #/.test(value)
  ) {
    return value;
  }
  return `'${value.replace(/'/g, "''")}'`;
}

/** Serialise plain JSON values as block-style YAML. */
export function dumpYaml(value: unknown, indent = 0): string {
  const pad = ' '.repeat(indent);
  if (Array.isArray(value)) {
    if (value.length === 0) return `${pad}[]\n`;
    return value
      .map((item) => {
        if (item !== null && typeof item === 'object') {
          const inner = dumpYaml(item, indent + 2);
          return `${pad}- ${inner.slice(indent + 2)}`;
        }
        return `${pad}- ${dumpScalar(item as string)}\n`;
      })
      .join('');
  }
  if (value !== null && typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>).filter(
      ([, v]) => v !== undefined
    );
    if (entries.length === 0) return `${pad}{}\n`;
    return entries
      .map(([key, v]) => {
        const k = dumpScalar(key);
        if (v !== null && typeof v === 'object') {
          const empty = Array.isArray(v) ? v.length === 0 : Object.keys(v).length === 0;
          if (empty) return `${pad}${k}: ${Array.isArray(v) ? '[]' : '{}'}\n`;
          return `${pad}${k}:\n${dumpYaml(v, indent + 2)}`;
        }
        return `${pad}${k}: ${dumpScalar(v as string)}\n`;
      })
      .join('');
  }
  return `${pad}${dumpScalar(value as string)}\n`;
}

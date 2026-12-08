/**
 * NullVoid's JavaScript parser: source text in, ESTree AST out.
 *
 * A recursive-descent parser for current ECMAScript (classes and private
 * members, async and generator functions, optional chaining, top-level await,
 * import attributes, `using` declarations, ...). It produces the standard
 * ESTree shape with `start`/`end` offsets and, on request, `loc` and `range`.
 *
 * The scanner reads untrusted code, and decides whether a file is a module or
 * a script by trying to parse it as a module first. So the parser applies the
 * early errors that tell the two apart (strict mode rules, redeclarations,
 * private names, `super`, labels, ...), not just the grammar.
 *
 * Its rules and its output follow acorn (MIT, Copyright (C) 2012-2022 by
 * various contributors), which the tests compare it against node for node.
 */

/* eslint-disable @typescript-eslint/no-explicit-any -- AST nodes are built field by field and re-typed in place (cover grammar), so the builder works on untyped nodes; the public API is typed. */

import type * as N from './ast';
import {
  Tokenizer,
  type Token,
  isIdentifierChar,
  isIdentifierStart,
  isLineTerminator,
  JsSyntaxError,
} from './tokenizer';

export interface ParseOptions {
  /** Accepted for compatibility; the parser always targets the latest syntax. */
  ecmaVersion?: number | 'latest';
  sourceType?: 'script' | 'module';
  allowHashBang?: boolean;
  allowReturnOutsideFunction?: boolean;
  allowImportExportEverywhere?: boolean;
  allowAwaitOutsideFunction?: boolean;
  /** Add `loc` (line/column) to every node. */
  locations?: boolean;
  /** Add `range: [start, end]` to every node. */
  ranges?: boolean;
}

const KEYWORDS = new Set(
  (
    'break case catch continue debugger default do else finally for function if return switch throw try var ' +
    'while with null true false instanceof typeof void delete new in this const class extends export import super'
  ).split(' ')
);
const STRICT_RESERVED = [
  'implements',
  'interface',
  'let',
  'package',
  'private',
  'protected',
  'public',
  'static',
  'yield',
];

// Scope flags.
const SCOPE_TOP = 1;
const SCOPE_FUNCTION = 2;
const SCOPE_ASYNC = 4;
const SCOPE_GENERATOR = 8;
const SCOPE_ARROW = 16;
const SCOPE_SIMPLE_CATCH = 32;
const SCOPE_SUPER = 64;
const SCOPE_DIRECT_SUPER = 128;
const SCOPE_CLASS_STATIC_BLOCK = 256;
const SCOPE_CLASS_FIELD_INIT = 512;
const SCOPE_VAR = SCOPE_TOP | SCOPE_FUNCTION | SCOPE_CLASS_STATIC_BLOCK;

const functionFlags = (isAsync: boolean, generator: boolean): number =>
  SCOPE_FUNCTION | (isAsync ? SCOPE_ASYNC : 0) | (generator ? SCOPE_GENERATOR : 0);

// Binding kinds.
const BIND_NONE = 0;
const BIND_VAR = 1;
const BIND_LEXICAL = 2;
const BIND_FUNCTION = 3;
const BIND_SIMPLE_CATCH = 4;
const BIND_OUTSIDE = 5;

// parseFunction statement flags.
const FUNC_STATEMENT = 1;
const FUNC_HANGING_STATEMENT = 2;
const FUNC_NULLABLE_ID = 4;

/** Binary operator precedence by token type (`**` is handled separately). */
const BINOP: Record<string, number> = {
  '||': 1,
  '??': 1,
  '&&': 2,
  '|': 3,
  '^': 4,
  '&': 5,
  '==': 6,
  '!=': 6,
  '===': 6,
  '!==': 6,
  '<': 7,
  '>': 7,
  '<=': 7,
  '>=': 7,
  _in: 7,
  _instanceof: 7,
  '<<': 8,
  '>>': 8,
  '>>>': 8,
  '+': 9,
  '-': 9,
  '%': 10,
  '*': 10,
  '/': 10,
};

const PREFIX = new Set(['!', '~', '+', '-', '++', '--', '_typeof', '_void', '_delete']);
const ASSIGN = new Set([
  '=',
  '+=',
  '-=',
  '*=',
  '/=',
  '%=',
  '**=',
  '<<=',
  '>>=',
  '>>>=',
  '&=',
  '|=',
  '^=',
  '&&=',
  '||=',
  '??=',
]);
/** Token types that can begin an expression (`/` and `/=` start a regular expression there). */
const STARTS_EXPR = new Set([
  'name',
  'privateId',
  'num',
  'string',
  'regexp',
  '[',
  '{',
  '(',
  '`',
  '++',
  '--',
  '!',
  '~',
  '+',
  '-',
  '/',
  '/=',
  '_function',
  '_new',
  '_this',
  '_super',
  '_class',
  '_import',
  '_null',
  '_true',
  '_false',
  '_typeof',
  '_void',
  '_delete',
]);
const IS_LOOP = new Set(['_do', '_for', '_while']);

const lineBreak = /\r\n?|\n|\u2028|\u2029/;
const skipWhiteSpace = /(?:\s|\/\/.*|\/\*[^]*?\*\/)*/g;
const directiveLiteral = /^(?:'((?:\\[^]|[^'\\])*?)'|"((?:\\[^]|[^"\\])*?)")/;
const loneSurrogate =
  /(?:[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?:[^\uD800-\uDBFF]|^)[\uDC00-\uDFFF])/;
const keywordRelationalOperator = /^in(stanceof)?$/;

class Scope {
  var: string[] = [];
  lexical: string[] = [];
  functions: string[] = [];
  constructor(readonly flags: number) {}
}

class DestructuringErrors {
  shorthandAssign = -1;
  trailingComma = -1;
  parenthesizedAssign = -1;
  parenthesizedBind = -1;
  doubleProto = -1;
}

interface Label {
  name?: string;
  kind: 'loop' | 'switch' | null;
  statementStart?: number;
}

const loopLabel: Label = { kind: 'loop' };
const switchLabel: Label = { kind: 'switch' };

/** `forInit`: false, true (no `in` operator), or 'await' (the head of `for await`). */
type ForInit = boolean | 'await';

const hasOwn = (obj: object, key: string): boolean =>
  Object.prototype.hasOwnProperty.call(obj, key);

class Parser {
  private readonly input: string;
  private readonly tok: Tokenizer;
  private readonly inModule: boolean;
  private readonly opts: Required<Omit<ParseOptions, 'ecmaVersion'>>;
  private readonly reservedWords: Set<string>;
  private readonly reservedWordsStrict: Set<string>;
  private readonly reservedWordsStrictBind: Set<string>;

  // Current token.
  private type = 'eof';
  private value: any = null;
  private start = 0;
  private end = 0;
  private containsEsc = false;
  private nlBefore = false;
  private raw: Token;
  private lastTokStart = 0;
  private lastTokEnd = 0;

  private strict: boolean;
  private potentialArrowAt = -1;
  private potentialArrowInForAwait = false;
  private yieldPos = 0;
  private awaitPos = 0;
  private awaitIdentPos = 0;
  private labels: Label[] = [];
  private undefinedExports: Record<string, any> = Object.create(null);
  private readonly scopeStack: Scope[] = [];
  private readonly privateNameStack: Array<{ declared: Record<string, string>; used: any[] }> = [];

  constructor(input: string, options: ParseOptions) {
    this.input = input;
    this.inModule = options.sourceType === 'module';
    this.opts = {
      sourceType: options.sourceType ?? 'script',
      allowHashBang: options.allowHashBang ?? false,
      allowReturnOutsideFunction: options.allowReturnOutsideFunction ?? false,
      allowImportExportEverywhere: options.allowImportExportEverywhere ?? false,
      allowAwaitOutsideFunction: options.allowAwaitOutsideFunction ?? false,
      locations: options.locations ?? false,
      ranges: options.ranges ?? false,
    };
    const reserved = this.inModule ? ['enum', 'await'] : ['enum'];
    this.reservedWords = new Set(reserved);
    this.reservedWordsStrict = new Set([...reserved, ...STRICT_RESERVED]);
    this.reservedWordsStrictBind = new Set([...reserved, ...STRICT_RESERVED, 'eval', 'arguments']);
    this.tok = new Tokenizer(input, this.inModule);
    this.strict = this.inModule || this.strictDirective(0);
    if (this.opts.allowHashBang) this.tok.skipHashBang();
    this.raw = { type: 'eof', value: undefined, start: 0, end: 0, nlBefore: false };
    this.enterScope(SCOPE_TOP);
  }

  // --- scope state ----------------------------------------------------------------

  private get inFunction(): boolean {
    return (this.currentVarScope().flags & SCOPE_FUNCTION) > 0;
  }

  private get inGenerator(): boolean {
    return (this.currentVarScope().flags & SCOPE_GENERATOR) > 0;
  }

  private get inAsync(): boolean {
    return (this.currentVarScope().flags & SCOPE_ASYNC) > 0;
  }

  private get canAwait(): boolean {
    for (let i = this.scopeStack.length - 1; i >= 0; i--) {
      const flags = (this.scopeStack[i] as Scope).flags;
      if (flags & (SCOPE_CLASS_STATIC_BLOCK | SCOPE_CLASS_FIELD_INIT)) return false;
      if (flags & SCOPE_FUNCTION) return (flags & SCOPE_ASYNC) > 0;
    }
    return this.inModule || this.opts.allowAwaitOutsideFunction;
  }

  private get allowSuper(): boolean {
    return (this.currentThisScope().flags & SCOPE_SUPER) > 0;
  }

  private get allowDirectSuper(): boolean {
    return (this.currentThisScope().flags & SCOPE_DIRECT_SUPER) > 0;
  }

  private get treatFunctionsAsVar(): boolean {
    return this.treatFunctionsAsVarInScope(this.currentScope());
  }

  private get allowNewDotTarget(): boolean {
    for (let i = this.scopeStack.length - 1; i >= 0; i--) {
      const flags = (this.scopeStack[i] as Scope).flags;
      if (
        flags & (SCOPE_CLASS_STATIC_BLOCK | SCOPE_CLASS_FIELD_INIT) ||
        (flags & SCOPE_FUNCTION && !(flags & SCOPE_ARROW))
      ) {
        return true;
      }
    }
    return false;
  }

  private get inClassStaticBlock(): boolean {
    return (this.currentVarScope().flags & SCOPE_CLASS_STATIC_BLOCK) > 0;
  }

  private enterScope(flags: number): void {
    this.scopeStack.push(new Scope(flags));
  }

  private exitScope(): void {
    this.scopeStack.pop();
  }

  private treatFunctionsAsVarInScope(scope: Scope): boolean {
    return (scope.flags & SCOPE_FUNCTION) > 0 || (!this.inModule && (scope.flags & SCOPE_TOP) > 0);
  }

  private declareName(name: string, bindingType: number, pos: number): void {
    let redeclared = false;
    if (bindingType === BIND_LEXICAL) {
      const scope = this.currentScope();
      redeclared =
        scope.lexical.includes(name) || scope.functions.includes(name) || scope.var.includes(name);
      scope.lexical.push(name);
      if (this.inModule && scope.flags & SCOPE_TOP) delete this.undefinedExports[name];
    } else if (bindingType === BIND_SIMPLE_CATCH) {
      this.currentScope().lexical.push(name);
    } else if (bindingType === BIND_FUNCTION) {
      const scope = this.currentScope();
      redeclared = this.treatFunctionsAsVar
        ? scope.lexical.includes(name)
        : scope.lexical.includes(name) || scope.var.includes(name);
      scope.functions.push(name);
    } else {
      for (let i = this.scopeStack.length - 1; i >= 0; --i) {
        const scope = this.scopeStack[i] as Scope;
        if (
          (scope.lexical.includes(name) &&
            !(scope.flags & SCOPE_SIMPLE_CATCH && scope.lexical[0] === name)) ||
          (!this.treatFunctionsAsVarInScope(scope) && scope.functions.includes(name))
        ) {
          redeclared = true;
          break;
        }
        scope.var.push(name);
        if (this.inModule && scope.flags & SCOPE_TOP) delete this.undefinedExports[name];
        if (scope.flags & SCOPE_VAR) break;
      }
    }
    if (redeclared) this.raise(pos, `Identifier '${name}' has already been declared`);
  }

  private checkLocalExport(id: any): void {
    const top = this.scopeStack[0] as Scope;
    if (!top.lexical.includes(id.name) && !top.var.includes(id.name))
      this.undefinedExports[id.name] = id;
  }

  private currentScope(): Scope {
    return this.scopeStack[this.scopeStack.length - 1] as Scope;
  }

  private currentVarScope(): Scope {
    for (let i = this.scopeStack.length - 1; ; i--) {
      const scope = this.scopeStack[i] as Scope;
      if (scope.flags & (SCOPE_VAR | SCOPE_CLASS_FIELD_INIT | SCOPE_CLASS_STATIC_BLOCK))
        return scope;
    }
  }

  private currentThisScope(): Scope {
    for (let i = this.scopeStack.length - 1; ; i--) {
      const scope = this.scopeStack[i] as Scope;
      if (
        scope.flags & (SCOPE_VAR | SCOPE_CLASS_FIELD_INIT | SCOPE_CLASS_STATIC_BLOCK) &&
        !(scope.flags & SCOPE_ARROW)
      ) {
        return scope;
      }
    }
  }

  // --- tokens -----------------------------------------------------------------------

  private setToken(t: Token): void {
    this.raw = t;
    this.start = t.start;
    this.end = t.end;
    this.value = t.value;
    this.nlBefore = t.nlBefore;
    this.containsEsc = t.escaped === true;
    switch (t.type) {
      case 'name':
        this.type = KEYWORDS.has(t.value as string) ? `_${t.value as string}` : 'name';
        break;
      case 'punc':
        this.type = t.value as string;
        break;
      case 'bigint':
        this.type = 'num';
        break;
      default:
        this.type = t.type;
    }
    if (t.legacyOctal && this.strict) {
      this.raise(t.start, t.type === 'num' ? 'Invalid number' : 'Octal literal in strict mode');
    }
  }

  private next(ignoreEscapeInKeyword = false): void {
    if (!ignoreEscapeInKeyword && this.type.charCodeAt(0) === 95 && this.containsEsc) {
      this.raise(this.start, `Escape sequence in keyword ${this.value as string}`);
    }
    this.lastTokStart = this.start;
    this.lastTokEnd = this.end;
    this.setToken(this.tok.next());
  }

  /** The current token type, read fresh (it changes as tokens are consumed). */
  private cur(): string {
    return this.type;
  }

  private eat(type: string): boolean {
    if (this.type === type) {
      this.next();
      return true;
    }
    return false;
  }

  private isContextual(name: string): boolean {
    return this.type === 'name' && this.value === name && !this.containsEsc;
  }

  private eatContextual(name: string): boolean {
    if (!this.isContextual(name)) return false;
    this.next();
    return true;
  }

  private expectContextual(name: string): void {
    if (!this.eatContextual(name)) this.unexpected();
  }

  private canInsertSemicolon(): boolean {
    return this.type === 'eof' || this.type === '}' || this.nlBefore;
  }

  private semicolon(): void {
    if (!this.eat(';') && !this.canInsertSemicolon()) this.unexpected();
  }

  private afterTrailingComma(type: string, notNext = false): boolean {
    if (this.type === type) {
      if (!notNext) this.next();
      return true;
    }
    return false;
  }

  private expect(type: string): void {
    if (!this.eat(type)) this.unexpected();
  }

  private unexpected(pos?: number): never {
    this.raise(pos ?? this.start, 'Unexpected token');
  }

  private raise(pos: number, message: string): never {
    this.tok.raise(pos, message);
  }

  /** Offset after whitespace and comments starting at `pos`. */
  private skipSpaceAt(pos: number): number {
    skipWhiteSpace.lastIndex = pos;
    return pos + (skipWhiteSpace.exec(this.input) as RegExpExecArray)[0].length;
  }

  /** Does the directive prologue starting at `start` contain "use strict"? */
  private strictDirective(start: number): boolean {
    for (;;) {
      start = this.skipSpaceAt(start);
      const match = directiveLiteral.exec(this.input.slice(start));
      if (!match) return false;
      if ((match[1] || match[2]) === 'use strict') {
        skipWhiteSpace.lastIndex = start + match[0].length;
        const spaceAfter = skipWhiteSpace.exec(this.input) as RegExpExecArray;
        const end = spaceAfter.index + spaceAfter[0].length;
        const next = this.input.charAt(end);
        return (
          next === ';' ||
          next === '}' ||
          (lineBreak.test(spaceAfter[0]) &&
            !(
              /[(`.[+\-/*%<>=,?^&]/.test(next) ||
              (next === '!' && this.input.charAt(end + 1) === '=')
            ))
        );
      }
      start = this.skipSpaceAt(start + match[0].length);
      if (this.input[start] === ';') start++;
    }
  }

  // --- nodes ------------------------------------------------------------------------

  private startNodeAt(pos: number): any {
    return { type: '', start: pos, end: 0 };
  }

  private startNode(): any {
    return this.startNodeAt(this.start);
  }

  private finishNodeAt(node: any, type: string, end: number): any {
    node.type = type;
    node.end = end;
    if (this.opts.locations)
      node.loc = { start: this.tok.position(node.start), end: this.tok.position(end) };
    if (this.opts.ranges) node.range = [node.start, end];
    return node;
  }

  private finishNode(node: any, type: string): any {
    return this.finishNodeAt(node, type, this.lastTokEnd);
  }

  private copyNode(node: any): any {
    return { ...node };
  }

  // --- program and statements -------------------------------------------------------

  parse(): N.Program {
    const node = this.startNodeAt(0);
    this.setToken(this.tok.next());
    const exports: Record<string, boolean> = Object.create(null);
    node.body = [];
    while (this.type !== 'eof') node.body.push(this.parseStatement(null, true, exports));
    if (this.inModule) {
      for (const name of Object.keys(this.undefinedExports)) {
        this.raise(this.undefinedExports[name].start, `Export '${name}' is not defined`);
      }
    }
    this.adaptDirectivePrologue(node.body);
    this.next();
    node.sourceType = this.opts.sourceType;
    return this.finishNode(node, 'Program');
  }

  private isLet(context?: string | null): boolean {
    if (!this.isContextual('let')) return false;
    const next = this.skipSpaceAt(this.tok.pos);
    let nextCh = this.input.charCodeAt(next);
    if (nextCh === 91 || nextCh === 92) return true; // '[', '\'
    if (context) return false;
    if (nextCh === 123 || (nextCh > 0xd7ff && nextCh < 0xdc00)) return true; // '{', astral
    if (isIdentifierStart(nextCh)) {
      let pos = next + 1;
      while (isIdentifierChar((nextCh = this.input.charCodeAt(pos)))) ++pos;
      if (nextCh === 92 || (nextCh > 0xd7ff && nextCh < 0xdc00)) return true;
      if (!keywordRelationalOperator.test(this.input.slice(next, pos))) return true;
    }
    return false;
  }

  private isAsyncFunction(): boolean {
    if (!this.isContextual('async')) return false;
    const next = this.skipSpaceAt(this.tok.pos);
    let after: number;
    return (
      !lineBreak.test(this.input.slice(this.tok.pos, next)) &&
      this.input.slice(next, next + 8) === 'function' &&
      (next + 8 === this.input.length ||
        !(
          isIdentifierChar((after = this.input.charCodeAt(next + 8))) ||
          (after > 0xd7ff && after < 0xdc00)
        ))
    );
  }

  private isUsingKeyword(isAwaitUsing: boolean, isFor: boolean): boolean {
    if (!this.isContextual(isAwaitUsing ? 'await' : 'using')) return false;
    const pos = this.tok.pos;
    let next = this.skipSpaceAt(pos);
    if (lineBreak.test(this.input.slice(pos, next))) return false;
    if (isAwaitUsing) {
      const awaitEndPos = next + 5;
      let after: number;
      if (
        this.input.slice(next, awaitEndPos) !== 'using' ||
        awaitEndPos === this.input.length ||
        isIdentifierChar((after = this.input.charCodeAt(awaitEndPos))) ||
        (after > 0xd7ff && after < 0xdc00)
      ) {
        return false;
      }
      const afterUsing = this.skipSpaceAt(awaitEndPos);
      if (lineBreak.test(this.input.slice(awaitEndPos, afterUsing))) return false;
      next = afterUsing;
    }
    if (isFor) {
      const ofEndPos = next + 2;
      if (this.input.slice(next, ofEndPos) === 'of') {
        const after = this.input.charCodeAt(ofEndPos);
        if (
          ofEndPos === this.input.length ||
          (!isIdentifierChar(after) && !(after > 0xd7ff && after < 0xdc00))
        )
          return false;
      }
    }
    const ch = this.input.charCodeAt(next);
    return isIdentifierStart(ch) || ch === 92 || (ch > 0xd7ff && ch < 0xdc00);
  }

  private isAwaitUsing(isFor: boolean): boolean {
    return this.isUsingKeyword(true, isFor);
  }

  private isUsing(isFor: boolean): boolean {
    return this.isUsingKeyword(false, isFor);
  }

  private parseStatement(
    context: string | null,
    topLevel = false,
    exports?: Record<string, boolean>
  ): any {
    let starttype = this.type;
    const node = this.startNode();
    let kind: string | undefined;

    if (this.isLet(context)) {
      starttype = '_var';
      kind = 'let';
    }

    switch (starttype) {
      case '_break':
      case '_continue':
        return this.parseBreakContinueStatement(node, starttype.slice(1));
      case '_debugger':
        this.next();
        this.semicolon();
        return this.finishNode(node, 'DebuggerStatement');
      case '_do':
        return this.parseDoStatement(node);
      case '_for':
        return this.parseForStatement(node);
      case '_function':
        if (context && (this.strict || (context !== 'if' && context !== 'label')))
          this.unexpected();
        return this.parseFunctionStatement(node, false, !context);
      case '_class':
        if (context) this.unexpected();
        return this.parseClass(node, true);
      case '_if':
        this.next();
        node.test = this.parseParenExpression();
        node.consequent = this.parseStatement('if');
        node.alternate = this.eat('_else') ? this.parseStatement('if') : null;
        return this.finishNode(node, 'IfStatement');
      case '_return':
        return this.parseReturnStatement(node);
      case '_switch':
        return this.parseSwitchStatement(node);
      case '_throw':
        this.next();
        if (this.nlBefore) this.raise(this.lastTokEnd, 'Illegal newline after throw');
        node.argument = this.parseExpression();
        this.semicolon();
        return this.finishNode(node, 'ThrowStatement');
      case '_try':
        return this.parseTryStatement(node);
      case '_const':
      case '_var':
        kind = kind ?? (this.value as string);
        if (context && kind !== 'var') this.unexpected();
        this.next();
        this.parseVar(node, false, kind);
        this.semicolon();
        return this.finishNode(node, 'VariableDeclaration');
      case '_while':
        this.next();
        node.test = this.parseParenExpression();
        this.labels.push(loopLabel);
        node.body = this.parseStatement('while');
        this.labels.pop();
        return this.finishNode(node, 'WhileStatement');
      case '_with':
        if (this.strict) this.raise(this.start, "'with' in strict mode");
        this.next();
        node.object = this.parseParenExpression();
        node.body = this.parseStatement('with');
        return this.finishNode(node, 'WithStatement');
      case '{':
        return this.parseBlock(true, node);
      case ';':
        this.next();
        return this.finishNode(node, 'EmptyStatement');
      case '_export':
      case '_import': {
        if (starttype === '_import') {
          const next = this.skipSpaceAt(this.tok.pos);
          const nextCh = this.input.charCodeAt(next);
          if (nextCh === 40 || nextCh === 46) {
            // import( or import.
            node.expression = this.parseExpression();
            this.semicolon();
            return this.finishNode(node, 'ExpressionStatement');
          }
        }
        if (!this.opts.allowImportExportEverywhere) {
          if (!topLevel)
            this.raise(this.start, "'import' and 'export' may only appear at the top level");
          if (!this.inModule)
            this.raise(
              this.start,
              "'import' and 'export' may appear only with 'sourceType: module'"
            );
        }
        return starttype === '_import' ? this.parseImport(node) : this.parseExport(node, exports);
      }
      default: {
        if (this.isAsyncFunction()) {
          if (context) this.unexpected();
          this.next();
          return this.parseFunctionStatement(node, true, !context);
        }
        const usingKind = this.isAwaitUsing(false)
          ? 'await using'
          : this.isUsing(false)
            ? 'using'
            : null;
        if (usingKind) {
          if (topLevel && this.opts.sourceType === 'script') {
            this.raise(
              this.start,
              'Using declaration cannot appear in the top level when source type is `script`'
            );
          }
          if (usingKind === 'await using') {
            if (!this.canAwait)
              this.raise(this.start, 'Await using cannot appear outside of async function');
            this.next();
          }
          this.next();
          this.parseVar(node, false, usingKind);
          this.semicolon();
          return this.finishNode(node, 'VariableDeclaration');
        }
        const maybeName = this.value;
        const expr = this.parseExpression();
        if (starttype === 'name' && expr.type === 'Identifier' && this.eat(':')) {
          return this.parseLabeledStatement(node, maybeName as string, expr, context);
        }
        node.expression = expr;
        this.semicolon();
        return this.finishNode(node, 'ExpressionStatement');
      }
    }
  }

  private parseBreakContinueStatement(node: any, keyword: string): any {
    const isBreak = keyword === 'break';
    this.next();
    if (this.eat(';') || this.canInsertSemicolon()) {
      node.label = null;
    } else if (this.type !== 'name') {
      this.unexpected();
    } else {
      node.label = this.parseIdent();
      this.semicolon();
    }
    let i = 0;
    for (; i < this.labels.length; ++i) {
      const lab = this.labels[i] as Label;
      if (node.label == null || lab.name === node.label.name) {
        if (lab.kind != null && (isBreak || lab.kind === 'loop')) break;
        if (node.label && isBreak) break;
      }
    }
    if (i === this.labels.length) this.raise(node.start, `Unsyntactic ${keyword}`);
    return this.finishNode(node, isBreak ? 'BreakStatement' : 'ContinueStatement');
  }

  private parseDoStatement(node: any): any {
    this.next();
    this.labels.push(loopLabel);
    node.body = this.parseStatement('do');
    this.labels.pop();
    if (this.type !== '_while') this.unexpected();
    this.next();
    node.test = this.parseParenExpression();
    this.eat(';');
    return this.finishNode(node, 'DoWhileStatement');
  }

  private parseForStatement(node: any): any {
    this.next();
    const awaitAt = this.canAwait && this.eatContextual('await') ? this.lastTokStart : -1;
    this.labels.push(loopLabel);
    this.enterScope(0);
    this.expect('(');
    if (this.type === ';') {
      if (awaitAt > -1) this.unexpected(awaitAt);
      return this.parseFor(node, null);
    }
    const isLet = this.isLet();
    if (this.type === '_var' || this.type === '_const' || isLet) {
      const init = this.startNode();
      const kind = isLet ? 'let' : (this.value as string);
      this.next();
      this.parseVar(init, true, kind);
      this.finishNode(init, 'VariableDeclaration');
      return this.parseForAfterInit(node, init, awaitAt);
    }
    const startsWithLet = this.isContextual('let');
    let isForOf = false;
    const usingKind = this.isUsing(true) ? 'using' : this.isAwaitUsing(true) ? 'await using' : null;
    if (usingKind) {
      const init = this.startNode();
      this.next();
      if (usingKind === 'await using') this.next();
      this.parseVar(init, true, usingKind);
      this.finishNode(init, 'VariableDeclaration');
      return this.parseForAfterInit(node, init, awaitAt);
    }
    const containsEsc = this.containsEsc;
    const refDestructuringErrors = new DestructuringErrors();
    const initPos = this.start;
    const init =
      awaitAt > -1
        ? this.parseExprSubscripts(refDestructuringErrors, 'await')
        : this.parseExpression(true, refDestructuringErrors);
    if (this.type === '_in' || (isForOf = this.isContextual('of'))) {
      if (awaitAt > -1) {
        if (this.type === '_in') this.unexpected(awaitAt);
        node.await = true;
      } else if (isForOf) {
        if (
          init.start === initPos &&
          !containsEsc &&
          init.type === 'Identifier' &&
          init.name === 'async'
        )
          this.unexpected();
        else node.await = false;
      }
      if (startsWithLet && isForOf)
        this.raise(init.start, "The left-hand side of a for-of loop may not start with 'let'.");
      this.toAssignable(init, false, refDestructuringErrors);
      this.checkLValPattern(init);
      return this.parseForIn(node, init);
    }
    this.checkExpressionErrors(refDestructuringErrors, true);
    if (awaitAt > -1) this.unexpected(awaitAt);
    return this.parseFor(node, init);
  }

  private parseForAfterInit(node: any, init: any, awaitAt: number): any {
    if ((this.type === '_in' || this.isContextual('of')) && init.declarations.length === 1) {
      if (this.type === '_in') {
        if (awaitAt > -1) this.unexpected(awaitAt);
      } else {
        node.await = awaitAt > -1;
      }
      return this.parseForIn(node, init);
    }
    if (awaitAt > -1) this.unexpected(awaitAt);
    return this.parseFor(node, init);
  }

  private parseFunctionStatement(node: any, isAsync: boolean, declarationPosition: boolean): any {
    this.next();
    return this.parseFunction(
      node,
      FUNC_STATEMENT | (declarationPosition ? 0 : FUNC_HANGING_STATEMENT),
      false,
      isAsync
    );
  }

  private parseReturnStatement(node: any): any {
    if (!this.inFunction && !this.opts.allowReturnOutsideFunction)
      this.raise(this.start, "'return' outside of function");
    this.next();
    if (this.eat(';') || this.canInsertSemicolon()) {
      node.argument = null;
    } else {
      node.argument = this.parseExpression();
      this.semicolon();
    }
    return this.finishNode(node, 'ReturnStatement');
  }

  private parseSwitchStatement(node: any): any {
    this.next();
    node.discriminant = this.parseParenExpression();
    node.cases = [];
    this.expect('{');
    this.labels.push(switchLabel);
    this.enterScope(0);
    let cur: any;
    let sawDefault = false;
    while (this.type !== '}') {
      if (this.type === '_case' || this.type === '_default') {
        const isCase = this.type === '_case';
        if (cur) this.finishNode(cur, 'SwitchCase');
        node.cases.push((cur = this.startNode()));
        cur.consequent = [];
        this.next();
        if (isCase) {
          cur.test = this.parseExpression();
        } else {
          if (sawDefault) this.raise(this.lastTokStart, 'Multiple default clauses');
          sawDefault = true;
          cur.test = null;
        }
        this.expect(':');
      } else {
        if (!cur) this.unexpected();
        cur.consequent.push(this.parseStatement(null));
      }
    }
    this.exitScope();
    if (cur) this.finishNode(cur, 'SwitchCase');
    this.next();
    this.labels.pop();
    return this.finishNode(node, 'SwitchStatement');
  }

  private parseCatchClauseParam(): any {
    const param = this.parseBindingAtom();
    const simple = param.type === 'Identifier';
    this.enterScope(simple ? SCOPE_SIMPLE_CATCH : 0);
    this.checkLValPattern(param, simple ? BIND_SIMPLE_CATCH : BIND_LEXICAL);
    this.expect(')');
    return param;
  }

  private parseTryStatement(node: any): any {
    this.next();
    node.block = this.parseBlock();
    node.handler = null;
    if (this.type === '_catch') {
      const clause = this.startNode();
      this.next();
      if (this.eat('(')) {
        clause.param = this.parseCatchClauseParam();
      } else {
        clause.param = null;
        this.enterScope(0);
      }
      clause.body = this.parseBlock(false);
      this.exitScope();
      node.handler = this.finishNode(clause, 'CatchClause');
    }
    node.finalizer = this.eat('_finally') ? this.parseBlock() : null;
    if (!node.handler && !node.finalizer) this.raise(node.start, 'Missing catch or finally clause');
    return this.finishNode(node, 'TryStatement');
  }

  private parseLabeledStatement(
    node: any,
    maybeName: string,
    expr: any,
    context: string | null
  ): any {
    for (const label of this.labels) {
      if (label.name === maybeName)
        this.raise(expr.start, `Label '${maybeName}' is already declared`);
    }
    const kind = IS_LOOP.has(this.type) ? 'loop' : this.type === '_switch' ? 'switch' : null;
    for (let i = this.labels.length - 1; i >= 0; i--) {
      const label = this.labels[i] as Label;
      if (label.statementStart === node.start) {
        label.statementStart = this.start;
        label.kind = kind;
      } else {
        break;
      }
    }
    this.labels.push({ name: maybeName, kind, statementStart: this.start });
    node.body = this.parseStatement(
      context ? (context.indexOf('label') === -1 ? `${context}label` : context) : 'label'
    );
    this.labels.pop();
    node.label = expr;
    return this.finishNode(node, 'LabeledStatement');
  }

  private parseBlock(
    createNewLexicalScope = true,
    node: any = this.startNode(),
    exitStrict = false
  ): any {
    node.body = [];
    this.expect('{');
    if (createNewLexicalScope) this.enterScope(0);
    while (this.type !== '}') node.body.push(this.parseStatement(null));
    if (exitStrict) this.strict = false;
    this.next();
    if (createNewLexicalScope) this.exitScope();
    return this.finishNode(node, 'BlockStatement');
  }

  private parseFor(node: any, init: any): any {
    node.init = init;
    this.expect(';');
    node.test = this.type === ';' ? null : this.parseExpression();
    this.expect(';');
    node.update = this.type === ')' ? null : this.parseExpression();
    this.expect(')');
    node.body = this.parseStatement('for');
    this.exitScope();
    this.labels.pop();
    return this.finishNode(node, 'ForStatement');
  }

  private parseForIn(node: any, init: any): any {
    const isForIn = this.type === '_in';
    this.next();
    if (
      init.type === 'VariableDeclaration' &&
      init.declarations[0].init != null &&
      (!isForIn ||
        this.strict ||
        init.kind !== 'var' ||
        init.declarations[0].id.type !== 'Identifier')
    ) {
      this.raise(
        init.start,
        `${isForIn ? 'for-in' : 'for-of'} loop variable declaration may not have an initializer`
      );
    }
    node.left = init;
    node.right = isForIn ? this.parseExpression() : this.parseMaybeAssign();
    this.expect(')');
    node.body = this.parseStatement('for');
    this.exitScope();
    this.labels.pop();
    return this.finishNode(node, isForIn ? 'ForInStatement' : 'ForOfStatement');
  }

  private parseVar(node: any, isFor: boolean, kind: string, allowMissingInitializer = false): any {
    node.declarations = [];
    node.kind = kind;
    for (;;) {
      const decl = this.startNode();
      decl.id =
        kind === 'using' || kind === 'await using' ? this.parseIdent() : this.parseBindingAtom();
      this.checkLValPattern(decl.id, kind === 'var' ? BIND_VAR : BIND_LEXICAL, false);
      if (this.eat('=')) {
        decl.init = this.parseMaybeAssign(isFor);
      } else if (
        !allowMissingInitializer &&
        kind === 'const' &&
        !(this.type === '_in' || this.isContextual('of'))
      ) {
        this.unexpected();
      } else if (
        !allowMissingInitializer &&
        (kind === 'using' || kind === 'await using') &&
        this.type !== '_in' &&
        !this.isContextual('of')
      ) {
        this.raise(this.lastTokEnd, `Missing initializer in ${kind} declaration`);
      } else if (
        !allowMissingInitializer &&
        decl.id.type !== 'Identifier' &&
        !(isFor && (this.type === '_in' || this.isContextual('of')))
      ) {
        this.raise(this.lastTokEnd, 'Complex binding patterns require an initialization value');
      } else {
        decl.init = null;
      }
      node.declarations.push(this.finishNode(decl, 'VariableDeclarator'));
      if (!this.eat(',')) break;
    }
    return node;
  }

  private initFunction(node: any): void {
    node.id = null;
    node.generator = node.expression = false;
    node.async = false;
  }

  private parseFunction(
    node: any,
    statement: number,
    allowExpressionBody: boolean,
    isAsync: boolean,
    forInit?: ForInit
  ): any {
    this.initFunction(node);
    if (this.type === '*' && statement & FUNC_HANGING_STATEMENT) this.unexpected();
    node.generator = this.eat('*');
    node.async = !!isAsync;

    if (statement & FUNC_STATEMENT) {
      node.id = statement & FUNC_NULLABLE_ID && this.type !== 'name' ? null : this.parseIdent();
      if (node.id && !(statement & FUNC_HANGING_STATEMENT)) {
        this.checkLValSimple(
          node.id,
          this.strict || node.generator || node.async
            ? this.treatFunctionsAsVar
              ? BIND_VAR
              : BIND_LEXICAL
            : BIND_FUNCTION
        );
      }
    }

    const oldYieldPos = this.yieldPos;
    const oldAwaitPos = this.awaitPos;
    const oldAwaitIdentPos = this.awaitIdentPos;
    this.yieldPos = 0;
    this.awaitPos = 0;
    this.awaitIdentPos = 0;
    this.enterScope(functionFlags(node.async, node.generator));

    if (!(statement & FUNC_STATEMENT)) node.id = this.type === 'name' ? this.parseIdent() : null;

    this.expect('(');
    node.params = this.parseBindingList(')', false, true);
    this.checkYieldAwaitInDefaultParams();
    this.parseFunctionBody(node, allowExpressionBody, false, forInit);

    this.yieldPos = oldYieldPos;
    this.awaitPos = oldAwaitPos;
    this.awaitIdentPos = oldAwaitIdentPos;
    return this.finishNode(
      node,
      statement & FUNC_STATEMENT ? 'FunctionDeclaration' : 'FunctionExpression'
    );
  }

  // --- classes ----------------------------------------------------------------------

  private parseClass(node: any, isStatement: boolean | 'nullableID'): any {
    this.next();
    const oldStrict = this.strict;
    this.strict = true;

    if (this.type === 'name') {
      node.id = this.parseIdent();
      if (isStatement) this.checkLValSimple(node.id, BIND_LEXICAL, false);
    } else {
      if (isStatement === true) this.unexpected();
      node.id = null;
    }
    node.superClass = this.eat('_extends') ? this.parseExprSubscripts(null, false) : null;

    const privateNameMap = this.enterClassBody();
    const classBody = this.startNode();
    let hadConstructor = false;
    classBody.body = [];
    this.expect('{');
    while (this.type !== '}') {
      const element = this.parseClassElement(node.superClass !== null);
      if (element) {
        classBody.body.push(element);
        if (element.type === 'MethodDefinition' && element.kind === 'constructor') {
          if (hadConstructor) this.raise(element.start, 'Duplicate constructor in the same class');
          hadConstructor = true;
        } else if (
          element.key &&
          element.key.type === 'PrivateIdentifier' &&
          isPrivateNameConflicted(privateNameMap, element)
        ) {
          this.raise(
            element.key.start,
            `Identifier '#${element.key.name as string}' has already been declared`
          );
        }
      }
    }
    this.strict = oldStrict;
    this.next();
    node.body = this.finishNode(classBody, 'ClassBody');
    this.exitClassBody();
    return this.finishNode(node, isStatement ? 'ClassDeclaration' : 'ClassExpression');
  }

  private parseClassElement(constructorAllowsSuper: boolean): any {
    if (this.eat(';')) return null;

    const node = this.startNode();
    let keyName = '';
    let isGenerator = false;
    let isAsync = false;
    let kind = 'method';
    let isStatic = false;

    if (this.eatContextual('static')) {
      if (this.eat('{')) {
        this.parseClassStaticBlock(node);
        return node;
      }
      if (this.isClassElementNameStart() || this.type === '*') isStatic = true;
      else keyName = 'static';
    }
    node.static = isStatic;
    if (!keyName && this.eatContextual('async')) {
      if ((this.isClassElementNameStart() || this.type === '*') && !this.canInsertSemicolon())
        isAsync = true;
      else keyName = 'async';
    }
    if (!keyName && this.eat('*')) isGenerator = true;
    if (!keyName && !isAsync && !isGenerator) {
      const lastValue = this.value as string;
      if (this.eatContextual('get') || this.eatContextual('set')) {
        if (this.isClassElementNameStart()) kind = lastValue;
        else keyName = lastValue;
      }
    }

    if (keyName) {
      node.computed = false;
      node.key = this.startNodeAt(this.lastTokStart);
      node.key.name = keyName;
      this.finishNode(node.key, 'Identifier');
    } else if (this.type === 'privateId') {
      if (this.value === 'constructor')
        this.raise(this.start, "Classes can't have an element named '#constructor'");
      node.computed = false;
      node.key = this.parsePrivateIdent();
    } else {
      this.parsePropertyName(node);
    }

    if (this.type === '(' || kind !== 'method' || isGenerator || isAsync) {
      const isConstructor = !node.static && checkKeyName(node, 'constructor');
      const allowsDirectSuper = isConstructor && constructorAllowsSuper;
      if (isConstructor && kind !== 'method')
        this.raise(node.key.start, "Constructor can't have get/set modifier");
      node.kind = isConstructor ? 'constructor' : kind;
      return this.parseClassMethod(node, isGenerator, isAsync, allowsDirectSuper);
    }
    return this.parseClassField(node);
  }

  private isClassElementNameStart(): boolean {
    return (
      this.type === 'name' ||
      this.type === 'privateId' ||
      this.type === 'num' ||
      this.type === 'string' ||
      this.type === '[' ||
      this.type.charCodeAt(0) === 95
    );
  }

  private parseClassMethod(
    method: any,
    isGenerator: boolean,
    isAsync: boolean,
    allowsDirectSuper: boolean
  ): any {
    const key = method.key;
    if (method.kind === 'constructor') {
      if (isGenerator) this.raise(key.start, "Constructor can't be a generator");
      if (isAsync) this.raise(key.start, "Constructor can't be an async method");
    } else if (method.static && checkKeyName(method, 'prototype')) {
      this.raise(key.start, 'Classes may not have a static property named prototype');
    }
    const value = (method.value = this.parseMethod(isGenerator, isAsync, allowsDirectSuper));
    if (method.kind === 'get' && value.params.length !== 0)
      this.raise(value.start, 'getter should have no params');
    if (method.kind === 'set' && value.params.length !== 1)
      this.raise(value.start, 'setter should have exactly one param');
    if (method.kind === 'set' && value.params[0].type === 'RestElement') {
      this.raise(value.params[0].start, 'Setter cannot use rest params');
    }
    return this.finishNode(method, 'MethodDefinition');
  }

  private parseClassField(field: any): any {
    if (checkKeyName(field, 'constructor')) {
      this.raise(field.key.start, "Classes can't have a field named 'constructor'");
    } else if (field.static && checkKeyName(field, 'prototype')) {
      this.raise(field.key.start, "Classes can't have a static field named 'prototype'");
    }
    if (this.eat('=')) {
      this.enterScope(SCOPE_CLASS_FIELD_INIT | SCOPE_SUPER);
      field.value = this.parseMaybeAssign();
      this.exitScope();
    } else {
      field.value = null;
    }
    this.semicolon();
    return this.finishNode(field, 'PropertyDefinition');
  }

  private parseClassStaticBlock(node: any): void {
    node.body = [];
    const oldLabels = this.labels;
    this.labels = [];
    this.enterScope(SCOPE_CLASS_STATIC_BLOCK | SCOPE_SUPER);
    while (this.type !== '}') node.body.push(this.parseStatement(null));
    this.next();
    this.exitScope();
    this.labels = oldLabels;
    this.finishNode(node, 'StaticBlock');
  }

  private enterClassBody(): Record<string, string> {
    const element = { declared: Object.create(null) as Record<string, string>, used: [] as any[] };
    this.privateNameStack.push(element);
    return element.declared;
  }

  private exitClassBody(): void {
    const { declared, used } = this.privateNameStack.pop() as {
      declared: Record<string, string>;
      used: any[];
    };
    const parent = this.privateNameStack[this.privateNameStack.length - 1];
    for (const id of used) {
      if (!hasOwn(declared, id.name)) {
        if (parent) parent.used.push(id);
        else
          this.raise(
            id.start,
            `Private field '#${id.name as string}' must be declared in an enclosing class`
          );
      }
    }
  }

  // --- modules ----------------------------------------------------------------------

  private parseExport(node: any, exports?: Record<string, boolean>): any {
    this.next();
    if (this.eat('*')) {
      if (this.eatContextual('as')) {
        node.exported = this.parseModuleExportName();
        this.checkExport(exports, node.exported, this.lastTokStart);
      } else {
        node.exported = null;
      }
      this.expectContextual('from');
      if (this.type !== 'string') this.unexpected();
      node.source = this.parseExprAtom();
      node.attributes = this.parseWithClause();
      this.semicolon();
      return this.finishNode(node, 'ExportAllDeclaration');
    }
    if (this.eat('_default')) {
      this.checkExport(exports, 'default', this.lastTokStart);
      let isAsync = false;
      if (this.type === '_function' || (isAsync = this.isAsyncFunction())) {
        const fNode = this.startNode();
        this.next();
        if (isAsync) this.next();
        node.declaration = this.parseFunction(
          fNode,
          FUNC_STATEMENT | FUNC_NULLABLE_ID,
          false,
          isAsync
        );
      } else if (this.type === '_class') {
        node.declaration = this.parseClass(this.startNode(), 'nullableID');
      } else {
        node.declaration = this.parseMaybeAssign();
        this.semicolon();
      }
      return this.finishNode(node, 'ExportDefaultDeclaration');
    }
    if (
      this.type === '_var' ||
      this.type === '_const' ||
      this.type === '_class' ||
      this.type === '_function' ||
      this.isLet() ||
      this.isAsyncFunction()
    ) {
      node.declaration = this.parseStatement(null);
      if (node.declaration.type === 'VariableDeclaration') {
        if (exports)
          for (const decl of node.declaration.declarations)
            this.checkPatternExport(exports, decl.id);
      } else {
        this.checkExport(exports, node.declaration.id, node.declaration.id.start);
      }
      node.specifiers = [];
      node.source = null;
      node.attributes = [];
    } else {
      node.declaration = null;
      node.specifiers = this.parseExportSpecifiers(exports);
      if (this.eatContextual('from')) {
        if (this.type !== 'string') this.unexpected();
        node.source = this.parseExprAtom();
        node.attributes = this.parseWithClause();
      } else {
        for (const spec of node.specifiers) {
          this.checkUnreserved(spec.local);
          this.checkLocalExport(spec.local);
          if (spec.local.type === 'Literal') {
            this.raise(
              spec.local.start,
              'A string literal cannot be used as an exported binding without `from`.'
            );
          }
        }
        node.source = null;
        node.attributes = [];
      }
      this.semicolon();
    }
    return this.finishNode(node, 'ExportNamedDeclaration');
  }

  private checkExport(exports: Record<string, boolean> | undefined, name: any, pos: number): void {
    if (!exports) return;
    if (typeof name !== 'string') name = name.type === 'Identifier' ? name.name : name.value;
    if (hasOwn(exports, name)) this.raise(pos, `Duplicate export '${name as string}'`);
    exports[name] = true;
  }

  private checkPatternExport(exports: Record<string, boolean>, pat: any): void {
    switch (pat.type) {
      case 'Identifier':
        this.checkExport(exports, pat, pat.start);
        break;
      case 'ObjectPattern':
        for (const prop of pat.properties) this.checkPatternExport(exports, prop);
        break;
      case 'ArrayPattern':
        for (const elt of pat.elements) if (elt) this.checkPatternExport(exports, elt);
        break;
      case 'Property':
        this.checkPatternExport(exports, pat.value);
        break;
      case 'AssignmentPattern':
        this.checkPatternExport(exports, pat.left);
        break;
      case 'RestElement':
        this.checkPatternExport(exports, pat.argument);
        break;
    }
  }

  private parseExportSpecifiers(exports?: Record<string, boolean>): any[] {
    const nodes: any[] = [];
    let first = true;
    this.expect('{');
    while (!this.eat('}')) {
      if (!first) {
        this.expect(',');
        if (this.afterTrailingComma('}')) break;
      } else {
        first = false;
      }
      const node = this.startNode();
      node.local = this.parseModuleExportName();
      node.exported = this.eatContextual('as') ? this.parseModuleExportName() : node.local;
      this.checkExport(exports, node.exported, node.exported.start);
      nodes.push(this.finishNode(node, 'ExportSpecifier'));
    }
    return nodes;
  }

  private parseImport(node: any): any {
    this.next();
    if (this.type === 'string') {
      node.specifiers = [];
      node.source = this.parseExprAtom();
    } else {
      node.specifiers = this.parseImportSpecifiers();
      this.expectContextual('from');
      if (this.type !== 'string') this.unexpected();
      node.source = this.parseExprAtom();
    }
    node.attributes = this.parseWithClause();
    this.semicolon();
    return this.finishNode(node, 'ImportDeclaration');
  }

  private parseImportSpecifiers(): any[] {
    const nodes: any[] = [];
    let first = true;
    if (this.type === 'name') {
      const node = this.startNode();
      node.local = this.parseIdent();
      this.checkLValSimple(node.local, BIND_LEXICAL);
      nodes.push(this.finishNode(node, 'ImportDefaultSpecifier'));
      if (!this.eat(',')) return nodes;
    }
    if (this.type === '*') {
      const node = this.startNode();
      this.next();
      this.expectContextual('as');
      node.local = this.parseIdent();
      this.checkLValSimple(node.local, BIND_LEXICAL);
      nodes.push(this.finishNode(node, 'ImportNamespaceSpecifier'));
      return nodes;
    }
    this.expect('{');
    while (!this.eat('}')) {
      if (!first) {
        this.expect(',');
        if (this.afterTrailingComma('}')) break;
      } else {
        first = false;
      }
      const node = this.startNode();
      node.imported = this.parseModuleExportName();
      if (this.eatContextual('as')) {
        node.local = this.parseIdent();
      } else {
        this.checkUnreserved(node.imported);
        node.local = node.imported;
      }
      this.checkLValSimple(node.local, BIND_LEXICAL);
      nodes.push(this.finishNode(node, 'ImportSpecifier'));
    }
    return nodes;
  }

  private parseWithClause(): any[] {
    const nodes: any[] = [];
    if (!this.eat('_with')) return nodes;
    this.expect('{');
    const attributeKeys: Record<string, boolean> = {};
    let first = true;
    while (!this.eat('}')) {
      if (!first) {
        this.expect(',');
        if (this.afterTrailingComma('}')) break;
      } else {
        first = false;
      }
      const attr = this.startNode();
      attr.key = this.type === 'string' ? this.parseExprAtom() : this.parseIdent(true);
      this.expect(':');
      if (this.type !== 'string') this.unexpected();
      attr.value = this.parseExprAtom();
      this.finishNode(attr, 'ImportAttribute');
      const keyName = attr.key.type === 'Identifier' ? attr.key.name : attr.key.value;
      if (hasOwn(attributeKeys, keyName))
        this.raise(attr.key.start, `Duplicate attribute key '${keyName as string}'`);
      attributeKeys[keyName] = true;
      nodes.push(attr);
    }
    return nodes;
  }

  private parseModuleExportName(): any {
    if (this.type === 'string') {
      const stringLiteral = this.parseLiteral(this.value);
      if (loneSurrogate.test(stringLiteral.value)) {
        this.raise(stringLiteral.start, 'An export name cannot include a lone surrogate.');
      }
      return stringLiteral;
    }
    return this.parseIdent(true);
  }

  private adaptDirectivePrologue(statements: any[]): void {
    for (let i = 0; i < statements.length && this.isDirectiveCandidate(statements[i]); ++i) {
      statements[i].directive = statements[i].expression.raw.slice(1, -1);
    }
  }

  private isDirectiveCandidate(statement: any): boolean {
    return (
      statement.type === 'ExpressionStatement' &&
      statement.expression.type === 'Literal' &&
      typeof statement.expression.value === 'string' &&
      (this.input[statement.start] === '"' || this.input[statement.start] === "'")
    );
  }

  // --- patterns (left-hand values) --------------------------------------------------

  private toAssignable(
    node: any,
    isBinding: boolean,
    refDestructuringErrors?: DestructuringErrors | null
  ): any {
    if (node) {
      switch (node.type) {
        case 'Identifier':
          if (this.inAsync && node.name === 'await') {
            this.raise(node.start, "Cannot use 'await' as identifier inside an async function");
          }
          break;
        case 'ObjectPattern':
        case 'ArrayPattern':
        case 'AssignmentPattern':
        case 'RestElement':
          break;
        case 'ObjectExpression':
          node.type = 'ObjectPattern';
          if (refDestructuringErrors) this.checkPatternErrors(refDestructuringErrors, true);
          for (const prop of node.properties) {
            this.toAssignable(prop, isBinding);
            if (
              prop.type === 'RestElement' &&
              (prop.argument.type === 'ArrayPattern' || prop.argument.type === 'ObjectPattern')
            ) {
              this.raise(prop.argument.start, 'Unexpected token');
            }
          }
          break;
        case 'Property':
          if (node.kind !== 'init')
            this.raise(node.key.start, "Object pattern can't contain getter or setter");
          this.toAssignable(node.value, isBinding);
          break;
        case 'ArrayExpression':
          node.type = 'ArrayPattern';
          if (refDestructuringErrors) this.checkPatternErrors(refDestructuringErrors, true);
          this.toAssignableList(node.elements, isBinding);
          break;
        case 'SpreadElement':
          node.type = 'RestElement';
          this.toAssignable(node.argument, isBinding);
          if (node.argument.type === 'AssignmentPattern')
            this.raise(node.argument.start, 'Rest elements cannot have a default value');
          break;
        case 'AssignmentExpression':
          if (node.operator !== '=')
            this.raise(
              node.left.end,
              "Only '=' operator can be used for specifying default value."
            );
          node.type = 'AssignmentPattern';
          delete node.operator;
          this.toAssignable(node.left, isBinding);
          break;
        case 'ChainExpression':
          this.raise(node.start, 'Optional chaining cannot appear in left-hand side');
        case 'MemberExpression':
          if (!isBinding) break;
          this.raise(node.start, 'Assigning to rvalue');
        default:
          this.raise(node.start, 'Assigning to rvalue');
      }
    } else if (refDestructuringErrors) {
      this.checkPatternErrors(refDestructuringErrors, true);
    }
    return node;
  }

  private toAssignableList(exprList: any[], isBinding: boolean): any[] {
    for (const elt of exprList) if (elt) this.toAssignable(elt, isBinding);
    return exprList;
  }

  private parseRestBinding(): any {
    const node = this.startNode();
    this.next();
    node.argument = this.parseBindingAtom();
    return this.finishNode(node, 'RestElement');
  }

  private parseBindingAtom(): any {
    if (this.type === '[') {
      const node = this.startNode();
      this.next();
      node.elements = this.parseBindingList(']', true, true);
      return this.finishNode(node, 'ArrayPattern');
    }
    if (this.type === '{') return this.parseObj(true);
    return this.parseIdent();
  }

  private parseBindingList(close: string, allowEmpty: boolean, allowTrailingComma: boolean): any[] {
    const elts: any[] = [];
    let first = true;
    while (!this.eat(close)) {
      if (first) first = false;
      else this.expect(',');
      if (allowEmpty && this.type === ',') {
        elts.push(null);
      } else if (allowTrailingComma && this.afterTrailingComma(close)) {
        break;
      } else if (this.type === '...') {
        const rest = this.parseRestBinding();
        elts.push(rest);
        if (this.cur() === ',')
          this.raise(this.start, 'Comma is not permitted after the rest element');
        this.expect(close);
        break;
      } else {
        elts.push(this.parseMaybeDefault(this.start));
      }
    }
    return elts;
  }

  private parseMaybeDefault(startPos: number, left?: any): any {
    left = left ?? this.parseBindingAtom();
    if (!this.eat('=')) return left;
    const node = this.startNodeAt(startPos);
    node.left = left;
    node.right = this.parseMaybeAssign();
    return this.finishNode(node, 'AssignmentPattern');
  }

  private checkLValSimple(
    expr: any,
    bindingType = BIND_NONE,
    checkClashes?: Record<string, boolean> | false | null
  ): void {
    const isBind = bindingType !== BIND_NONE;
    switch (expr.type) {
      case 'Identifier':
        if (this.strict && this.reservedWordsStrictBind.has(expr.name)) {
          this.raise(
            expr.start,
            `${isBind ? 'Binding ' : 'Assigning to '}${expr.name as string} in strict mode`
          );
        }
        if (isBind) {
          if (bindingType === BIND_LEXICAL && expr.name === 'let') {
            this.raise(expr.start, 'let is disallowed as a lexically bound name');
          }
          if (checkClashes) {
            if (hasOwn(checkClashes, expr.name)) this.raise(expr.start, 'Argument name clash');
            checkClashes[expr.name] = true;
          }
          if (bindingType !== BIND_OUTSIDE) this.declareName(expr.name, bindingType, expr.start);
        }
        break;
      case 'ChainExpression':
        this.raise(expr.start, 'Optional chaining cannot appear in left-hand side');
      case 'MemberExpression':
        if (isBind) this.raise(expr.start, 'Binding member expression');
        break;
      default:
        this.raise(expr.start, `${isBind ? 'Binding' : 'Assigning to'} rvalue`);
    }
  }

  private checkLValPattern(
    expr: any,
    bindingType = BIND_NONE,
    checkClashes?: Record<string, boolean> | false | null
  ): void {
    switch (expr.type) {
      case 'ObjectPattern':
        for (const prop of expr.properties)
          this.checkLValInnerPattern(prop, bindingType, checkClashes);
        break;
      case 'ArrayPattern':
        for (const elem of expr.elements)
          if (elem) this.checkLValInnerPattern(elem, bindingType, checkClashes);
        break;
      default:
        this.checkLValSimple(expr, bindingType, checkClashes);
    }
  }

  private checkLValInnerPattern(
    expr: any,
    bindingType = BIND_NONE,
    checkClashes?: Record<string, boolean> | false | null
  ): void {
    switch (expr.type) {
      case 'Property':
        this.checkLValInnerPattern(expr.value, bindingType, checkClashes);
        break;
      case 'AssignmentPattern':
        this.checkLValPattern(expr.left, bindingType, checkClashes);
        break;
      case 'RestElement':
        this.checkLValPattern(expr.argument, bindingType, checkClashes);
        break;
      default:
        this.checkLValPattern(expr, bindingType, checkClashes);
    }
  }

  private checkPatternErrors(
    refDestructuringErrors: DestructuringErrors | null | undefined,
    isAssign: boolean
  ): void {
    if (!refDestructuringErrors) return;
    if (refDestructuringErrors.trailingComma > -1) {
      this.raise(
        refDestructuringErrors.trailingComma,
        'Comma is not permitted after the rest element'
      );
    }
    const parens = isAssign
      ? refDestructuringErrors.parenthesizedAssign
      : refDestructuringErrors.parenthesizedBind;
    if (parens > -1) this.raise(parens, isAssign ? 'Assigning to rvalue' : 'Parenthesized pattern');
  }

  private checkExpressionErrors(
    refDestructuringErrors: DestructuringErrors | null | undefined,
    andThrow = false
  ): boolean {
    if (!refDestructuringErrors) return false;
    const { shorthandAssign, doubleProto } = refDestructuringErrors;
    if (!andThrow) return shorthandAssign >= 0 || doubleProto >= 0;
    if (shorthandAssign >= 0) {
      this.raise(
        shorthandAssign,
        'Shorthand property assignments are valid only in destructuring patterns'
      );
    }
    if (doubleProto >= 0) this.raise(doubleProto, 'Redefinition of __proto__ property');
    return false;
  }

  private checkYieldAwaitInDefaultParams(): void {
    if (this.yieldPos && (!this.awaitPos || this.yieldPos < this.awaitPos)) {
      this.raise(this.yieldPos, 'Yield expression cannot be a default value');
    }
    if (this.awaitPos) this.raise(this.awaitPos, 'Await expression cannot be a default value');
  }

  private isSimpleAssignTarget(expr: any): boolean {
    return expr.type === 'Identifier' || expr.type === 'MemberExpression';
  }

  // --- expressions ------------------------------------------------------------------

  private checkPropClash(
    prop: any,
    propHash: { proto?: boolean },
    refDestructuringErrors?: DestructuringErrors | null
  ): void {
    if (prop.type === 'SpreadElement') return;
    if (prop.computed || prop.method || prop.shorthand) return;
    const key = prop.key;
    let name: string;
    switch (key.type) {
      case 'Identifier':
        name = key.name;
        break;
      case 'Literal':
        name = String(key.value);
        break;
      default:
        return;
    }
    if (name === '__proto__' && prop.kind === 'init') {
      if (propHash.proto) {
        if (refDestructuringErrors) {
          if (refDestructuringErrors.doubleProto < 0)
            refDestructuringErrors.doubleProto = key.start;
        } else {
          this.raise(key.start, 'Redefinition of __proto__ property');
        }
      }
      propHash.proto = true;
    }
  }

  private parseExpression(
    forInit?: ForInit,
    refDestructuringErrors?: DestructuringErrors | null
  ): any {
    const startPos = this.start;
    const expr = this.parseMaybeAssign(forInit, refDestructuringErrors);
    if (this.type === ',') {
      const node = this.startNodeAt(startPos);
      node.expressions = [expr];
      while (this.eat(','))
        node.expressions.push(this.parseMaybeAssign(forInit, refDestructuringErrors));
      return this.finishNode(node, 'SequenceExpression');
    }
    return expr;
  }

  private parseMaybeAssign(
    forInit?: ForInit,
    refDestructuringErrors?: DestructuringErrors | null
  ): any {
    if (this.isContextual('yield') && this.inGenerator) return this.parseYield(forInit);

    let ownDestructuringErrors = false;
    let oldParenAssign = -1;
    let oldTrailingComma = -1;
    let oldDoubleProto = -1;
    if (refDestructuringErrors) {
      oldParenAssign = refDestructuringErrors.parenthesizedAssign;
      oldTrailingComma = refDestructuringErrors.trailingComma;
      oldDoubleProto = refDestructuringErrors.doubleProto;
      refDestructuringErrors.parenthesizedAssign = refDestructuringErrors.trailingComma = -1;
    } else {
      refDestructuringErrors = new DestructuringErrors();
      ownDestructuringErrors = true;
    }

    const startPos = this.start;
    if (this.type === '(' || this.type === 'name') {
      this.potentialArrowAt = this.start;
      this.potentialArrowInForAwait = forInit === 'await';
    }
    let left = this.parseMaybeConditional(forInit, refDestructuringErrors);
    if (ASSIGN.has(this.type)) {
      const node = this.startNodeAt(startPos);
      node.operator = this.value;
      if (this.type === '=') left = this.toAssignable(left, false, refDestructuringErrors);
      if (!ownDestructuringErrors) {
        refDestructuringErrors.parenthesizedAssign =
          refDestructuringErrors.trailingComma =
          refDestructuringErrors.doubleProto =
            -1;
      }
      if (refDestructuringErrors.shorthandAssign >= left.start)
        refDestructuringErrors.shorthandAssign = -1;
      if (this.type === '=') this.checkLValPattern(left);
      else this.checkLValSimple(left);
      node.left = left;
      this.next();
      node.right = this.parseMaybeAssign(forInit);
      if (oldDoubleProto > -1) refDestructuringErrors.doubleProto = oldDoubleProto;
      return this.finishNode(node, 'AssignmentExpression');
    }
    if (ownDestructuringErrors) this.checkExpressionErrors(refDestructuringErrors, true);
    if (oldParenAssign > -1) refDestructuringErrors.parenthesizedAssign = oldParenAssign;
    if (oldTrailingComma > -1) refDestructuringErrors.trailingComma = oldTrailingComma;
    return left;
  }

  private parseMaybeConditional(
    forInit: ForInit | undefined,
    refDestructuringErrors: DestructuringErrors
  ): any {
    const startPos = this.start;
    const expr = this.parseExprOps(forInit, refDestructuringErrors);
    if (this.checkExpressionErrors(refDestructuringErrors)) return expr;
    if (this.eat('?')) {
      const node = this.startNodeAt(startPos);
      node.test = expr;
      node.consequent = this.parseMaybeAssign();
      this.expect(':');
      node.alternate = this.parseMaybeAssign(forInit);
      return this.finishNode(node, 'ConditionalExpression');
    }
    return expr;
  }

  private parseExprOps(
    forInit: ForInit | undefined,
    refDestructuringErrors: DestructuringErrors
  ): any {
    const startPos = this.start;
    const expr = this.parseMaybeUnary(refDestructuringErrors, false, false, forInit);
    if (this.checkExpressionErrors(refDestructuringErrors)) return expr;
    return expr.start === startPos && expr.type === 'ArrowFunctionExpression'
      ? expr
      : this.parseExprOp(expr, startPos, -1, forInit);
  }

  private parseExprOp(
    left: any,
    leftStartPos: number,
    minPrec: number,
    forInit: ForInit | undefined
  ): any {
    let prec = BINOP[this.type];
    if (prec !== undefined && (!forInit || this.type !== '_in')) {
      if (prec > minPrec) {
        const logical = this.type === '||' || this.type === '&&';
        const coalesce = this.type === '??';
        if (coalesce) {
          // `??` binds like `&&` on its right so that mixing is detected below.
          prec = BINOP['&&'] as number;
        }
        const op = this.value;
        this.next();
        const startPos = this.start;
        const right = this.parseExprOp(
          this.parseMaybeUnary(null, false, false, forInit),
          startPos,
          prec,
          forInit
        );
        const node = this.buildBinary(leftStartPos, left, right, op, logical || coalesce);
        if (
          (logical && this.type === '??') ||
          (coalesce && (this.type === '||' || this.type === '&&'))
        ) {
          this.raise(
            this.start,
            'Logical expressions and coalesce expressions cannot be mixed. Wrap either by parentheses'
          );
        }
        return this.parseExprOp(node, leftStartPos, minPrec, forInit);
      }
    }
    return left;
  }

  private buildBinary(startPos: number, left: any, right: any, op: string, logical: boolean): any {
    if (right.type === 'PrivateIdentifier')
      this.raise(right.start, 'Private identifier can only be left side of binary expression');
    const node = this.startNodeAt(startPos);
    node.left = left;
    node.operator = op;
    node.right = right;
    return this.finishNode(node, logical ? 'LogicalExpression' : 'BinaryExpression');
  }

  private parseMaybeUnary(
    refDestructuringErrors: DestructuringErrors | null,
    sawUnary: boolean,
    incDec: boolean,
    forInit: ForInit | undefined
  ): any {
    const startPos = this.start;
    let expr: any;
    if (this.isContextual('await') && this.canAwait) {
      expr = this.parseAwait(forInit);
      sawUnary = true;
    } else if (PREFIX.has(this.type)) {
      const node = this.startNode();
      const update = this.type === '++' || this.type === '--';
      node.operator = this.value;
      node.prefix = true;
      this.next();
      node.argument = this.parseMaybeUnary(null, true, update, forInit);
      this.checkExpressionErrors(refDestructuringErrors, true);
      if (update) this.checkLValSimple(node.argument);
      else if (this.strict && node.operator === 'delete' && node.argument.type === 'Identifier') {
        this.raise(node.start, 'Deleting local variable in strict mode');
      } else if (node.operator === 'delete' && isPrivateFieldAccess(node.argument)) {
        this.raise(node.start, 'Private fields can not be deleted');
      } else sawUnary = true;
      expr = this.finishNode(node, update ? 'UpdateExpression' : 'UnaryExpression');
    } else if (!sawUnary && this.type === 'privateId') {
      if (forInit || this.privateNameStack.length === 0) this.unexpected();
      expr = this.parsePrivateIdent();
      if (this.cur() !== '_in') this.unexpected();
    } else {
      expr = this.parseExprSubscripts(refDestructuringErrors, forInit);
      if (this.checkExpressionErrors(refDestructuringErrors)) return expr;
      while ((this.type === '++' || this.type === '--') && !this.canInsertSemicolon()) {
        const node = this.startNodeAt(startPos);
        node.operator = this.value;
        node.prefix = false;
        node.argument = expr;
        this.checkLValSimple(expr);
        this.next();
        expr = this.finishNode(node, 'UpdateExpression');
      }
    }

    if (!incDec && this.eat('**')) {
      if (sawUnary) this.unexpected(this.lastTokStart);
      return this.buildBinary(
        startPos,
        expr,
        this.parseMaybeUnary(null, false, false, forInit),
        '**',
        false
      );
    }
    return expr;
  }

  private parseExprSubscripts(
    refDestructuringErrors: DestructuringErrors | null,
    forInit: ForInit | undefined
  ): any {
    const startPos = this.start;
    const expr = this.parseExprAtom(refDestructuringErrors, forInit);
    if (
      expr.type === 'ArrowFunctionExpression' &&
      this.input.slice(this.lastTokStart, this.lastTokEnd) !== ')'
    )
      return expr;
    const result = this.parseSubscripts(expr, startPos, false, forInit);
    if (refDestructuringErrors && result.type === 'MemberExpression') {
      if (refDestructuringErrors.parenthesizedAssign >= result.start)
        refDestructuringErrors.parenthesizedAssign = -1;
      if (refDestructuringErrors.parenthesizedBind >= result.start)
        refDestructuringErrors.parenthesizedBind = -1;
      if (refDestructuringErrors.trailingComma >= result.start)
        refDestructuringErrors.trailingComma = -1;
    }
    return result;
  }

  private parseSubscripts(
    base: any,
    startPos: number,
    noCalls: boolean,
    forInit: ForInit | undefined
  ): any {
    const maybeAsyncArrow =
      base.type === 'Identifier' &&
      base.name === 'async' &&
      this.lastTokEnd === base.end &&
      !this.canInsertSemicolon() &&
      base.end - base.start === 5 &&
      this.potentialArrowAt === base.start;
    let optionalChained = false;
    for (;;) {
      let element = this.parseSubscript(
        base,
        startPos,
        noCalls,
        maybeAsyncArrow,
        optionalChained,
        forInit
      );
      if (element.optional) optionalChained = true;
      if (element === base || element.type === 'ArrowFunctionExpression') {
        if (optionalChained) {
          const chainNode = this.startNodeAt(startPos);
          chainNode.expression = element;
          element = this.finishNode(chainNode, 'ChainExpression');
        }
        return element;
      }
      base = element;
    }
  }

  private parseSubscript(
    base: any,
    startPos: number,
    noCalls: boolean,
    maybeAsyncArrow: boolean,
    optionalChained: boolean,
    forInit: ForInit | undefined
  ): any {
    const optional = this.eat('?.');
    if (noCalls && optional)
      this.raise(
        this.lastTokStart,
        'Optional chaining cannot appear in the callee of new expressions'
      );

    const computed = this.eat('[');
    if (computed || (optional && this.type !== '(' && this.type !== '`') || this.eat('.')) {
      const node = this.startNodeAt(startPos);
      node.object = base;
      if (computed) {
        node.property = this.parseExpression();
        this.expect(']');
      } else if (this.type === 'privateId' && base.type !== 'Super') {
        node.property = this.parsePrivateIdent();
      } else {
        node.property = this.parseIdent(true);
      }
      node.computed = computed;
      node.optional = optional;
      return this.finishNode(node, 'MemberExpression');
    }
    if (!noCalls && this.eat('(')) {
      const refDestructuringErrors = new DestructuringErrors();
      const oldYieldPos = this.yieldPos;
      const oldAwaitPos = this.awaitPos;
      const oldAwaitIdentPos = this.awaitIdentPos;
      this.yieldPos = 0;
      this.awaitPos = 0;
      this.awaitIdentPos = 0;
      const exprList = this.parseExprList(')', true, false, refDestructuringErrors);
      if (maybeAsyncArrow && !optional && !this.canInsertSemicolon() && this.eat('=>')) {
        this.checkPatternErrors(refDestructuringErrors, false);
        this.checkYieldAwaitInDefaultParams();
        if (this.awaitIdentPos > 0)
          this.raise(
            this.awaitIdentPos,
            "Cannot use 'await' as identifier inside an async function"
          );
        this.yieldPos = oldYieldPos;
        this.awaitPos = oldAwaitPos;
        this.awaitIdentPos = oldAwaitIdentPos;
        return this.parseArrowExpression(this.startNodeAt(startPos), exprList, true, forInit);
      }
      this.checkExpressionErrors(refDestructuringErrors, true);
      this.yieldPos = oldYieldPos || this.yieldPos;
      this.awaitPos = oldAwaitPos || this.awaitPos;
      this.awaitIdentPos = oldAwaitIdentPos || this.awaitIdentPos;
      const node = this.startNodeAt(startPos);
      node.callee = base;
      node.arguments = exprList;
      node.optional = optional;
      return this.finishNode(node, 'CallExpression');
    }
    if (this.type === '`') {
      if (optional || optionalChained) {
        this.raise(
          this.start,
          'Optional chaining cannot appear in the tag of tagged template expressions'
        );
      }
      const node = this.startNodeAt(startPos);
      node.tag = base;
      node.quasi = this.parseTemplate(true);
      return this.finishNode(node, 'TaggedTemplateExpression');
    }
    return base;
  }

  private parseExprAtom(
    refDestructuringErrors?: DestructuringErrors | null,
    forInit?: ForInit,
    forNew = false
  ): any {
    if (this.type === '/' || this.type === '/=')
      this.setToken(this.tok.readRegexp(this.start, this.nlBefore));

    let node: any;
    const canBeArrow = this.potentialArrowAt === this.start;
    switch (this.type) {
      case '_super':
        if (!this.allowSuper) this.raise(this.start, "'super' keyword outside a method");
        node = this.startNode();
        this.next();
        if (this.cur() === '(' && !this.allowDirectSuper)
          this.raise(node.start, 'super() call outside constructor of a subclass');
        if (this.cur() !== '.' && this.cur() !== '[' && this.cur() !== '(') this.unexpected();
        return this.finishNode(node, 'Super');

      case '_this':
        node = this.startNode();
        this.next();
        return this.finishNode(node, 'ThisExpression');

      case 'name': {
        const startPos = this.start;
        const containsEsc = this.containsEsc;
        let id = this.parseIdent(false);
        if (
          !containsEsc &&
          id.name === 'async' &&
          !this.canInsertSemicolon() &&
          this.eat('_function')
        ) {
          return this.parseFunction(this.startNodeAt(startPos), 0, false, true, forInit);
        }
        if (canBeArrow && !this.canInsertSemicolon()) {
          if (this.eat('=>'))
            return this.parseArrowExpression(this.startNodeAt(startPos), [id], false, forInit);
          if (
            id.name === 'async' &&
            this.type === 'name' &&
            !containsEsc &&
            (!this.potentialArrowInForAwait || this.value !== 'of' || this.containsEsc)
          ) {
            id = this.parseIdent(false);
            if (this.canInsertSemicolon() || !this.eat('=>')) this.unexpected();
            return this.parseArrowExpression(this.startNodeAt(startPos), [id], true, forInit);
          }
        }
        return id;
      }

      case 'regexp': {
        const regex = this.raw.regex as { pattern: string; flags: string };
        node = this.parseLiteral(this.value);
        node.regex = { pattern: regex.pattern, flags: regex.flags };
        return node;
      }

      case 'num':
      case 'string':
        return this.parseLiteral(this.value);

      case '_null':
      case '_true':
      case '_false':
        node = this.startNode();
        node.value = this.type === '_null' ? null : this.type === '_true';
        node.raw = this.type.slice(1);
        this.next();
        return this.finishNode(node, 'Literal');

      case '(': {
        const start = this.start;
        const expr = this.parseParenAndDistinguishExpression(canBeArrow, forInit);
        if (refDestructuringErrors) {
          if (refDestructuringErrors.parenthesizedAssign < 0 && !this.isSimpleAssignTarget(expr)) {
            refDestructuringErrors.parenthesizedAssign = start;
          }
          if (refDestructuringErrors.parenthesizedBind < 0)
            refDestructuringErrors.parenthesizedBind = start;
        }
        return expr;
      }

      case '[':
        node = this.startNode();
        this.next();
        node.elements = this.parseExprList(']', true, true, refDestructuringErrors);
        return this.finishNode(node, 'ArrayExpression');

      case '{':
        return this.parseObj(false, refDestructuringErrors);

      case '_function':
        node = this.startNode();
        this.next();
        return this.parseFunction(node, 0, false, false);

      case '_class':
        return this.parseClass(this.startNode(), false);

      case '_new':
        return this.parseNew();

      case '`':
        return this.parseTemplate(false);

      case '_import':
        return this.parseExprImport(forNew);

      default:
        this.unexpected();
    }
  }

  private parseExprImport(forNew: boolean): any {
    const node = this.startNode();
    if (this.containsEsc) this.raise(this.start, 'Escape sequence in keyword import');
    this.next();
    if (this.type === '(' && !forNew) {
      this.next();
      node.source = this.parseMaybeAssign();
      if (!this.eat(')')) {
        this.expect(',');
        if (!this.afterTrailingComma(')')) {
          node.options = this.parseMaybeAssign();
          if (!this.eat(')')) {
            this.expect(',');
            if (!this.afterTrailingComma(')')) this.unexpected();
          }
        } else {
          node.options = null;
        }
      } else {
        node.options = null;
      }
      return this.finishNode(node, 'ImportExpression');
    }
    if (this.type === '.') {
      const meta = this.startNodeAt(node.start);
      meta.name = 'import';
      node.meta = this.finishNode(meta, 'Identifier');
      this.next();
      const containsEsc = this.containsEsc;
      node.property = this.parseIdent(true);
      if (node.property.name !== 'meta') {
        this.raise(node.property.start, "The only valid meta property for import is 'import.meta'");
      }
      if (containsEsc) this.raise(node.start, "'import.meta' must not contain escaped characters");
      if (this.opts.sourceType !== 'module' && !this.opts.allowImportExportEverywhere) {
        this.raise(node.start, "Cannot use 'import.meta' outside a module");
      }
      return this.finishNode(node, 'MetaProperty');
    }
    this.unexpected();
  }

  private parseLiteral(value: unknown): any {
    const node = this.startNode();
    node.value = value;
    node.raw = this.input.slice(this.start, this.end);
    if (node.raw.charCodeAt(node.raw.length - 1) === 110) {
      node.bigint =
        node.value != null ? String(node.value) : node.raw.slice(0, -1).replace(/_/g, '');
    }
    this.next();
    return this.finishNode(node, 'Literal');
  }

  private parseParenExpression(): any {
    this.expect('(');
    const val = this.parseExpression();
    this.expect(')');
    return val;
  }

  private parseParenAndDistinguishExpression(
    canBeArrow: boolean,
    forInit: ForInit | undefined
  ): any {
    const startPos = this.start;
    this.next();
    const innerStartPos = this.start;
    const exprList: any[] = [];
    let first = true;
    let lastIsComma = false;
    const refDestructuringErrors = new DestructuringErrors();
    const oldYieldPos = this.yieldPos;
    const oldAwaitPos = this.awaitPos;
    let spreadStart = 0;
    this.yieldPos = 0;
    this.awaitPos = 0;
    while (this.type !== ')') {
      if (first) first = false;
      else this.expect(',');
      if (this.afterTrailingComma(')', true)) {
        lastIsComma = true;
        break;
      } else if (this.type === '...') {
        spreadStart = this.start;
        exprList.push(this.parseRestBinding());
        if (this.cur() === ',')
          this.raise(this.start, 'Comma is not permitted after the rest element');
        break;
      } else {
        exprList.push(this.parseMaybeAssign(false, refDestructuringErrors));
      }
    }
    const innerEndPos = this.lastTokEnd;
    this.expect(')');

    if (canBeArrow && !this.canInsertSemicolon() && this.eat('=>')) {
      this.checkPatternErrors(refDestructuringErrors, false);
      this.checkYieldAwaitInDefaultParams();
      this.yieldPos = oldYieldPos;
      this.awaitPos = oldAwaitPos;
      return this.parseArrowExpression(this.startNodeAt(startPos), exprList, false, forInit);
    }

    if (!exprList.length || lastIsComma) this.unexpected(this.lastTokStart);
    if (spreadStart) this.unexpected(spreadStart);
    this.checkExpressionErrors(refDestructuringErrors, true);
    this.yieldPos = oldYieldPos || this.yieldPos;
    this.awaitPos = oldAwaitPos || this.awaitPos;

    if (exprList.length > 1) {
      const val = this.startNodeAt(innerStartPos);
      val.expressions = exprList;
      return this.finishNodeAt(val, 'SequenceExpression', innerEndPos);
    }
    return exprList[0];
  }

  private parseNew(): any {
    if (this.containsEsc) this.raise(this.start, 'Escape sequence in keyword new');
    const node = this.startNode();
    this.next();
    if (this.type === '.') {
      const meta = this.startNodeAt(node.start);
      meta.name = 'new';
      node.meta = this.finishNode(meta, 'Identifier');
      this.next();
      const containsEsc = this.containsEsc;
      node.property = this.parseIdent(true);
      if (node.property.name !== 'target') {
        this.raise(node.property.start, "The only valid meta property for new is 'new.target'");
      }
      if (containsEsc) this.raise(node.start, "'new.target' must not contain escaped characters");
      if (!this.allowNewDotTarget) {
        this.raise(node.start, "'new.target' can only be used in functions and class static block");
      }
      return this.finishNode(node, 'MetaProperty');
    }
    const startPos = this.start;
    node.callee = this.parseSubscripts(
      this.parseExprAtom(null, false, true),
      startPos,
      true,
      false
    );
    node.arguments = this.eat('(') ? this.parseExprList(')', true, false) : [];
    return this.finishNode(node, 'NewExpression');
  }

  /**
   * Template literal at the current backtick token. Template text is read
   * straight from the tokenizer; expressions inside `${ }` are parsed normally.
   */
  private parseTemplate(isTagged: boolean): any {
    const node = this.startNode();
    node.expressions = [];
    let chunk = this.tok.readTemplateChunk(this.end);
    node.quasis = [this.templateElement(chunk, isTagged)];
    while (!chunk.tail) {
      this.tok.pos = chunk.end + 2; // past "${"
      this.lastTokStart = chunk.end;
      this.lastTokEnd = chunk.end + 2;
      this.setToken(this.tok.next());
      node.expressions.push(this.parseExpression());
      if (this.type !== '}') this.unexpected();
      chunk = this.tok.readTemplateChunk(this.end);
      node.quasis.push(this.templateElement(chunk, isTagged));
    }
    this.tok.pos = chunk.end + 1; // past the closing backtick
    this.lastTokStart = chunk.end;
    this.lastTokEnd = chunk.end + 1;
    this.setToken(this.tok.next());
    return this.finishNode(node, 'TemplateLiteral');
  }

  private templateElement(chunk: Token, isTagged: boolean): any {
    if (chunk.invalidEscape && !isTagged)
      this.raise(chunk.start, 'Bad escape sequence in untagged template literal');
    const elem = this.startNodeAt(chunk.start);
    elem.value = {
      raw: this.input.slice(chunk.start, chunk.end).replace(/\r\n?/g, '\n'),
      cooked: chunk.invalidEscape ? null : (chunk.cooked ?? null),
    };
    elem.tail = chunk.tail === true;
    return this.finishNodeAt(elem, 'TemplateElement', chunk.end);
  }

  private isAsyncProp(prop: any): boolean {
    return (
      !prop.computed &&
      prop.key.type === 'Identifier' &&
      prop.key.name === 'async' &&
      (this.type === 'name' ||
        this.type === 'num' ||
        this.type === 'string' ||
        this.type === '[' ||
        this.type.charCodeAt(0) === 95 ||
        this.type === '*') &&
      !this.nlBefore
    );
  }

  private parseObj(isPattern: boolean, refDestructuringErrors?: DestructuringErrors | null): any {
    const node = this.startNode();
    let first = true;
    const propHash = {};
    node.properties = [];
    this.next();
    while (!this.eat('}')) {
      if (!first) {
        this.expect(',');
        if (this.afterTrailingComma('}')) break;
      } else {
        first = false;
      }
      const prop = this.parseProperty(isPattern, refDestructuringErrors);
      if (!isPattern) this.checkPropClash(prop, propHash, refDestructuringErrors);
      node.properties.push(prop);
    }
    return this.finishNode(node, isPattern ? 'ObjectPattern' : 'ObjectExpression');
  }

  private parseProperty(
    isPattern: boolean,
    refDestructuringErrors?: DestructuringErrors | null
  ): any {
    const prop = this.startNode();
    if (this.eat('...')) {
      if (isPattern) {
        prop.argument = this.parseIdent(false);
        if (this.type === ',')
          this.raise(this.start, 'Comma is not permitted after the rest element');
        return this.finishNode(prop, 'RestElement');
      }
      prop.argument = this.parseMaybeAssign(false, refDestructuringErrors);
      if (this.type === ',' && refDestructuringErrors && refDestructuringErrors.trailingComma < 0) {
        refDestructuringErrors.trailingComma = this.start;
      }
      return this.finishNode(prop, 'SpreadElement');
    }
    prop.method = false;
    prop.shorthand = false;
    const startPos = this.start;
    let isGenerator = false;
    if (!isPattern) isGenerator = this.eat('*');
    const containsEsc = this.containsEsc;
    this.parsePropertyName(prop);
    let isAsync = false;
    if (!isPattern && !containsEsc && !isGenerator && this.isAsyncProp(prop)) {
      isAsync = true;
      isGenerator = this.eat('*');
      this.parsePropertyName(prop);
    }
    this.parsePropertyValue(
      prop,
      isPattern,
      isGenerator,
      isAsync,
      startPos,
      refDestructuringErrors,
      containsEsc
    );
    return this.finishNode(prop, 'Property');
  }

  private parsePropertyValue(
    prop: any,
    isPattern: boolean,
    isGenerator: boolean,
    isAsync: boolean,
    startPos: number,
    refDestructuringErrors: DestructuringErrors | null | undefined,
    containsEsc: boolean
  ): void {
    if ((isGenerator || isAsync) && this.type === ':') this.unexpected();

    if (this.eat(':')) {
      prop.value = isPattern
        ? this.parseMaybeDefault(this.start)
        : this.parseMaybeAssign(false, refDestructuringErrors);
      prop.kind = 'init';
    } else if (this.type === '(') {
      if (isPattern) this.unexpected();
      prop.method = true;
      prop.value = this.parseMethod(isGenerator, isAsync);
      prop.kind = 'init';
    } else if (
      !isPattern &&
      !containsEsc &&
      !prop.computed &&
      prop.key.type === 'Identifier' &&
      (prop.key.name === 'get' || prop.key.name === 'set') &&
      this.type !== ',' &&
      this.type !== '}' &&
      this.type !== '='
    ) {
      if (isGenerator || isAsync) this.unexpected();
      const kind = prop.key.name;
      this.parsePropertyName(prop);
      prop.value = this.parseMethod(false, false);
      prop.kind = kind;
      const paramCount = kind === 'get' ? 0 : 1;
      if (prop.value.params.length !== paramCount) {
        this.raise(
          prop.value.start,
          kind === 'get' ? 'getter should have no params' : 'setter should have exactly one param'
        );
      } else if (kind === 'set' && prop.value.params[0].type === 'RestElement') {
        this.raise(prop.value.params[0].start, 'Setter cannot use rest params');
      }
    } else if (!prop.computed && prop.key.type === 'Identifier') {
      if (isGenerator || isAsync) this.unexpected();
      this.checkUnreserved(prop.key);
      if (prop.key.name === 'await' && !this.awaitIdentPos) this.awaitIdentPos = startPos;
      if (isPattern) {
        prop.value = this.parseMaybeDefault(startPos, this.copyNode(prop.key));
      } else if (this.type === '=' && refDestructuringErrors) {
        if (refDestructuringErrors.shorthandAssign < 0)
          refDestructuringErrors.shorthandAssign = this.start;
        prop.value = this.parseMaybeDefault(startPos, this.copyNode(prop.key));
      } else {
        prop.value = this.copyNode(prop.key);
      }
      prop.kind = 'init';
      prop.shorthand = true;
    } else {
      this.unexpected();
    }
  }

  private parsePropertyName(prop: any): any {
    if (this.eat('[')) {
      prop.computed = true;
      prop.key = this.parseMaybeAssign();
      this.expect(']');
      return prop.key;
    }
    prop.computed = false;
    return (prop.key =
      this.type === 'num' || this.type === 'string' ? this.parseExprAtom() : this.parseIdent(true));
  }

  private parseMethod(isGenerator: boolean, isAsync: boolean, allowDirectSuper = false): any {
    const node = this.startNode();
    const oldYieldPos = this.yieldPos;
    const oldAwaitPos = this.awaitPos;
    const oldAwaitIdentPos = this.awaitIdentPos;
    this.initFunction(node);
    node.generator = isGenerator;
    node.async = !!isAsync;
    this.yieldPos = 0;
    this.awaitPos = 0;
    this.awaitIdentPos = 0;
    this.enterScope(
      functionFlags(isAsync, node.generator) |
        SCOPE_SUPER |
        (allowDirectSuper ? SCOPE_DIRECT_SUPER : 0)
    );
    this.expect('(');
    node.params = this.parseBindingList(')', false, true);
    this.checkYieldAwaitInDefaultParams();
    this.parseFunctionBody(node, false, true, false);
    this.yieldPos = oldYieldPos;
    this.awaitPos = oldAwaitPos;
    this.awaitIdentPos = oldAwaitIdentPos;
    return this.finishNode(node, 'FunctionExpression');
  }

  private parseArrowExpression(
    node: any,
    params: any[],
    isAsync: boolean,
    forInit: ForInit | undefined
  ): any {
    const oldYieldPos = this.yieldPos;
    const oldAwaitPos = this.awaitPos;
    const oldAwaitIdentPos = this.awaitIdentPos;
    this.enterScope(functionFlags(isAsync, false) | SCOPE_ARROW);
    this.initFunction(node);
    node.async = !!isAsync;
    this.yieldPos = 0;
    this.awaitPos = 0;
    this.awaitIdentPos = 0;
    node.params = this.toAssignableList(params, true);
    this.parseFunctionBody(node, true, false, forInit);
    this.yieldPos = oldYieldPos;
    this.awaitPos = oldAwaitPos;
    this.awaitIdentPos = oldAwaitIdentPos;
    return this.finishNode(node, 'ArrowFunctionExpression');
  }

  private parseFunctionBody(
    node: any,
    isArrowFunction: boolean,
    isMethod: boolean,
    forInit: ForInit | undefined
  ): void {
    const isExpression = isArrowFunction && this.type !== '{';
    const oldStrict = this.strict;
    let useStrict = false;

    if (isExpression) {
      node.body = this.parseMaybeAssign(forInit);
      node.expression = true;
      this.checkParams(node, false);
    } else {
      const nonSimple = !this.isSimpleParamList(node.params);
      if (!oldStrict || nonSimple) {
        useStrict = this.strictDirective(this.end);
        if (useStrict && nonSimple) {
          this.raise(
            node.start,
            "Illegal 'use strict' directive in function with non-simple parameter list"
          );
        }
      }
      const oldLabels = this.labels;
      this.labels = [];
      if (useStrict) this.strict = true;
      this.checkParams(
        node,
        !oldStrict &&
          !useStrict &&
          !isArrowFunction &&
          !isMethod &&
          this.isSimpleParamList(node.params)
      );
      if (this.strict && node.id) this.checkLValSimple(node.id, BIND_OUTSIDE);
      node.body = this.parseBlock(false, undefined, useStrict && !oldStrict);
      node.expression = false;
      this.adaptDirectivePrologue(node.body.body);
      this.labels = oldLabels;
    }
    this.exitScope();
  }

  private isSimpleParamList(params: any[]): boolean {
    return params.every((param) => param.type === 'Identifier');
  }

  private checkParams(node: any, allowDuplicates: boolean): void {
    const nameHash: Record<string, boolean> = Object.create(null);
    for (const param of node.params)
      this.checkLValInnerPattern(param, BIND_VAR, allowDuplicates ? null : nameHash);
  }

  private parseExprList(
    close: string,
    allowTrailingComma: boolean,
    allowEmpty: boolean,
    refDestructuringErrors?: DestructuringErrors | null
  ): any[] {
    const elts: any[] = [];
    let first = true;
    while (!this.eat(close)) {
      if (!first) {
        this.expect(',');
        if (allowTrailingComma && this.afterTrailingComma(close)) break;
      } else {
        first = false;
      }
      let elt: any;
      if (allowEmpty && this.type === ',') {
        elt = null;
      } else if (this.type === '...') {
        elt = this.startNode();
        this.next();
        elt.argument = this.parseMaybeAssign(false, refDestructuringErrors);
        this.finishNode(elt, 'SpreadElement');
        if (
          refDestructuringErrors &&
          this.cur() === ',' &&
          refDestructuringErrors.trailingComma < 0
        ) {
          refDestructuringErrors.trailingComma = this.start;
        }
      } else {
        elt = this.parseMaybeAssign(false, refDestructuringErrors);
      }
      elts.push(elt);
    }
    return elts;
  }

  private checkUnreserved(ref: any): void {
    const { start, name } = ref;
    if (this.inGenerator && name === 'yield')
      this.raise(start, "Cannot use 'yield' as identifier inside a generator");
    if (this.inAsync && name === 'await')
      this.raise(start, "Cannot use 'await' as identifier inside an async function");
    if (!(this.currentThisScope().flags & SCOPE_VAR) && name === 'arguments') {
      this.raise(start, "Cannot use 'arguments' in class field initializer");
    }
    if (this.inClassStaticBlock && (name === 'arguments' || name === 'await')) {
      this.raise(start, `Cannot use ${name as string} in class static initialization block`);
    }
    if (KEYWORDS.has(name)) this.raise(start, `Unexpected keyword '${name as string}'`);
    const re = this.strict ? this.reservedWordsStrict : this.reservedWords;
    if (re.has(name)) {
      if (!this.inAsync && name === 'await')
        this.raise(start, "Cannot use keyword 'await' outside an async function");
      this.raise(start, `The keyword '${name as string}' is reserved`);
    }
  }

  private parseIdent(liberal = false): any {
    const node = this.startNode();
    if (this.type === 'name' || this.type.charCodeAt(0) === 95) {
      node.name = this.value;
    } else {
      this.unexpected();
    }
    this.next(liberal);
    this.finishNode(node, 'Identifier');
    if (!liberal) {
      this.checkUnreserved(node);
      if (node.name === 'await' && !this.awaitIdentPos) this.awaitIdentPos = node.start;
    }
    return node;
  }

  private parsePrivateIdent(): any {
    const node = this.startNode();
    if (this.type !== 'privateId') this.unexpected();
    node.name = this.value;
    this.next();
    this.finishNode(node, 'PrivateIdentifier');
    if (this.privateNameStack.length === 0) {
      this.raise(
        node.start,
        `Private field '#${node.name as string}' must be declared in an enclosing class`
      );
    }
    (this.privateNameStack[this.privateNameStack.length - 1] as { used: any[] }).used.push(node);
    return node;
  }

  private parseYield(forInit: ForInit | undefined): any {
    if (!this.yieldPos) this.yieldPos = this.start;
    const node = this.startNode();
    this.next();
    if (
      this.type === ';' ||
      this.canInsertSemicolon() ||
      (this.type !== '*' && !STARTS_EXPR.has(this.type))
    ) {
      node.delegate = false;
      node.argument = null;
    } else {
      node.delegate = this.eat('*');
      node.argument = this.parseMaybeAssign(forInit);
    }
    return this.finishNode(node, 'YieldExpression');
  }

  private parseAwait(forInit: ForInit | undefined): any {
    if (!this.awaitPos) this.awaitPos = this.start;
    const node = this.startNode();
    this.next();
    node.argument = this.parseMaybeUnary(null, true, false, forInit);
    return this.finishNode(node, 'AwaitExpression');
  }
}

function isPrivateFieldAccess(node: any): boolean {
  return (
    (node.type === 'MemberExpression' && node.property.type === 'PrivateIdentifier') ||
    (node.type === 'ChainExpression' && isPrivateFieldAccess(node.expression))
  );
}

/** Getter/setter pairs may share a private name; anything else may not. */
function isPrivateNameConflicted(privateNameMap: Record<string, string>, element: any): boolean {
  const name = element.key.name as string;
  const curr = privateNameMap[name];
  let next = 'true';
  if (element.type === 'MethodDefinition' && (element.kind === 'get' || element.kind === 'set')) {
    next = (element.static ? 's' : 'i') + (element.kind as string);
  }
  if (
    (curr === 'iget' && next === 'iset') ||
    (curr === 'iset' && next === 'iget') ||
    (curr === 'sget' && next === 'sset') ||
    (curr === 'sset' && next === 'sget')
  ) {
    privateNameMap[name] = 'true';
    return false;
  }
  if (!curr) {
    privateNameMap[name] = next;
    return false;
  }
  return true;
}

function checkKeyName(node: any, name: string): boolean {
  const { computed, key } = node;
  return (
    !computed &&
    ((key.type === 'Identifier' && key.name === name) ||
      (key.type === 'Literal' && key.value === name))
  );
}

/** Parse JavaScript source into an ESTree Program. Throws a SyntaxError on invalid input. */
export function parse(input: string, options: ParseOptions = {}): N.Program {
  return new Parser(String(input), options).parse();
}

export { JsSyntaxError, isLineTerminator };

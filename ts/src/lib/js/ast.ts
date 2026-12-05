/**
 * ESTree node types produced by NullVoid's JavaScript parser (./parser.ts).
 * The shape follows the ESTree spec (https://github.com/estree/estree), the
 * same format other JavaScript tools use, so analysis code reads like any
 * ESTree consumer.
 */

export interface Position {
  /** 1-based line number. */
  line: number;
  /** 0-based column, in UTF-16 code units. */
  column: number;
}

export interface SourceLocation {
  start: Position;
  end: Position;
}

export interface BaseNode {
  type: string;
  start: number;
  end: number;
  loc?: SourceLocation;
  range?: [number, number];
}

// --- Identifiers and literals ------------------------------------------------

export interface Identifier extends BaseNode {
  type: 'Identifier';
  name: string;
}

export interface PrivateIdentifier extends BaseNode {
  type: 'PrivateIdentifier';
  name: string;
}

export interface Literal extends BaseNode {
  type: 'Literal';
  value: string | number | boolean | null | bigint | RegExp;
  raw: string;
  regex?: { pattern: string; flags: string };
  bigint?: string;
}

// --- Program and statements --------------------------------------------------

export interface Program extends BaseNode {
  type: 'Program';
  body: Array<Statement | ModuleDeclaration>;
  sourceType: 'script' | 'module';
}

export interface ExpressionStatement extends BaseNode {
  type: 'ExpressionStatement';
  expression: Expression;
  directive?: string;
}

export interface BlockStatement extends BaseNode {
  type: 'BlockStatement';
  body: Statement[];
}

export interface StaticBlock extends BaseNode {
  type: 'StaticBlock';
  body: Statement[];
}

export interface EmptyStatement extends BaseNode {
  type: 'EmptyStatement';
}

export interface DebuggerStatement extends BaseNode {
  type: 'DebuggerStatement';
}

export interface WithStatement extends BaseNode {
  type: 'WithStatement';
  object: Expression;
  body: Statement;
}

export interface ReturnStatement extends BaseNode {
  type: 'ReturnStatement';
  argument: Expression | null;
}

export interface LabeledStatement extends BaseNode {
  type: 'LabeledStatement';
  label: Identifier;
  body: Statement;
}

export interface BreakStatement extends BaseNode {
  type: 'BreakStatement';
  label: Identifier | null;
}

export interface ContinueStatement extends BaseNode {
  type: 'ContinueStatement';
  label: Identifier | null;
}

export interface IfStatement extends BaseNode {
  type: 'IfStatement';
  test: Expression;
  consequent: Statement;
  alternate: Statement | null;
}

export interface SwitchStatement extends BaseNode {
  type: 'SwitchStatement';
  discriminant: Expression;
  cases: SwitchCase[];
}

export interface SwitchCase extends BaseNode {
  type: 'SwitchCase';
  test: Expression | null;
  consequent: Statement[];
}

export interface ThrowStatement extends BaseNode {
  type: 'ThrowStatement';
  argument: Expression;
}

export interface TryStatement extends BaseNode {
  type: 'TryStatement';
  block: BlockStatement;
  handler: CatchClause | null;
  finalizer: BlockStatement | null;
}

export interface CatchClause extends BaseNode {
  type: 'CatchClause';
  param: Pattern | null;
  body: BlockStatement;
}

export interface WhileStatement extends BaseNode {
  type: 'WhileStatement';
  test: Expression;
  body: Statement;
}

export interface DoWhileStatement extends BaseNode {
  type: 'DoWhileStatement';
  body: Statement;
  test: Expression;
}

export interface ForStatement extends BaseNode {
  type: 'ForStatement';
  init: VariableDeclaration | Expression | null;
  test: Expression | null;
  update: Expression | null;
  body: Statement;
}

export interface ForInStatement extends BaseNode {
  type: 'ForInStatement';
  left: VariableDeclaration | Pattern;
  right: Expression;
  body: Statement;
}

export interface ForOfStatement extends BaseNode {
  type: 'ForOfStatement';
  left: VariableDeclaration | Pattern;
  right: Expression;
  body: Statement;
  await: boolean;
}

export interface FunctionDeclaration extends BaseFunction {
  type: 'FunctionDeclaration';
  id: Identifier | null;
  body: BlockStatement;
}

export interface VariableDeclaration extends BaseNode {
  type: 'VariableDeclaration';
  declarations: VariableDeclarator[];
  kind: 'var' | 'let' | 'const' | 'using' | 'await using';
}

export interface VariableDeclarator extends BaseNode {
  type: 'VariableDeclarator';
  id: Pattern;
  init: Expression | null;
}

export interface ClassDeclaration extends BaseClass {
  type: 'ClassDeclaration';
  id: Identifier | null;
}

export type Statement =
  | ExpressionStatement
  | BlockStatement
  | StaticBlock
  | EmptyStatement
  | DebuggerStatement
  | WithStatement
  | ReturnStatement
  | LabeledStatement
  | BreakStatement
  | ContinueStatement
  | IfStatement
  | SwitchStatement
  | ThrowStatement
  | TryStatement
  | WhileStatement
  | DoWhileStatement
  | ForStatement
  | ForInStatement
  | ForOfStatement
  | FunctionDeclaration
  | VariableDeclaration
  | ClassDeclaration;

// --- Functions and classes ---------------------------------------------------

export interface BaseFunction extends BaseNode {
  id: Identifier | null;
  params: Pattern[];
  body: BlockStatement | Expression;
  generator: boolean;
  async: boolean;
  expression: boolean;
}

export interface FunctionExpression extends BaseFunction {
  type: 'FunctionExpression';
  body: BlockStatement;
}

export interface ArrowFunctionExpression extends BaseFunction {
  type: 'ArrowFunctionExpression';
}

export interface BaseClass extends BaseNode {
  id: Identifier | null;
  superClass: Expression | null;
  body: ClassBody;
}

export interface ClassExpression extends BaseClass {
  type: 'ClassExpression';
}

export interface ClassBody extends BaseNode {
  type: 'ClassBody';
  body: Array<MethodDefinition | PropertyDefinition | StaticBlock>;
}

export interface MethodDefinition extends BaseNode {
  type: 'MethodDefinition';
  key: Expression | PrivateIdentifier;
  value: FunctionExpression;
  kind: 'constructor' | 'method' | 'get' | 'set';
  computed: boolean;
  static: boolean;
}

export interface PropertyDefinition extends BaseNode {
  type: 'PropertyDefinition';
  key: Expression | PrivateIdentifier;
  value: Expression | null;
  computed: boolean;
  static: boolean;
}

// --- Expressions -------------------------------------------------------------

export interface ThisExpression extends BaseNode {
  type: 'ThisExpression';
}

export interface Super extends BaseNode {
  type: 'Super';
}

export interface ArrayExpression extends BaseNode {
  type: 'ArrayExpression';
  elements: Array<Expression | SpreadElement | null>;
}

export interface ObjectExpression extends BaseNode {
  type: 'ObjectExpression';
  properties: Array<Property | SpreadElement>;
}

export interface Property extends BaseNode {
  type: 'Property';
  key: Expression;
  value: Expression | Pattern;
  kind: 'init' | 'get' | 'set';
  method: boolean;
  shorthand: boolean;
  computed: boolean;
}

export interface SpreadElement extends BaseNode {
  type: 'SpreadElement';
  argument: Expression;
}

export interface UnaryExpression extends BaseNode {
  type: 'UnaryExpression';
  operator: '-' | '+' | '!' | '~' | 'typeof' | 'void' | 'delete';
  prefix: true;
  argument: Expression;
}

export interface UpdateExpression extends BaseNode {
  type: 'UpdateExpression';
  operator: '++' | '--';
  prefix: boolean;
  argument: Expression;
}

export interface BinaryExpression extends BaseNode {
  type: 'BinaryExpression';
  operator: string;
  left: Expression | PrivateIdentifier;
  right: Expression;
}

export interface LogicalExpression extends BaseNode {
  type: 'LogicalExpression';
  operator: '||' | '&&' | '??';
  left: Expression;
  right: Expression;
}

export interface AssignmentExpression extends BaseNode {
  type: 'AssignmentExpression';
  operator: string;
  left: Pattern;
  right: Expression;
}

export interface ConditionalExpression extends BaseNode {
  type: 'ConditionalExpression';
  test: Expression;
  consequent: Expression;
  alternate: Expression;
}

export interface CallExpression extends BaseNode {
  type: 'CallExpression';
  callee: Expression | Super;
  arguments: Array<Expression | SpreadElement>;
  optional: boolean;
}

export interface NewExpression extends BaseNode {
  type: 'NewExpression';
  callee: Expression;
  arguments: Array<Expression | SpreadElement>;
}

export interface MemberExpression extends BaseNode {
  type: 'MemberExpression';
  object: Expression | Super;
  property: Expression | PrivateIdentifier;
  computed: boolean;
  optional: boolean;
}

export interface ChainExpression extends BaseNode {
  type: 'ChainExpression';
  expression: MemberExpression | CallExpression;
}

export interface SequenceExpression extends BaseNode {
  type: 'SequenceExpression';
  expressions: Expression[];
}

export interface YieldExpression extends BaseNode {
  type: 'YieldExpression';
  argument: Expression | null;
  delegate: boolean;
}

export interface AwaitExpression extends BaseNode {
  type: 'AwaitExpression';
  argument: Expression;
}

export interface TemplateLiteral extends BaseNode {
  type: 'TemplateLiteral';
  quasis: TemplateElement[];
  expressions: Expression[];
}

export interface TemplateElement extends BaseNode {
  type: 'TemplateElement';
  tail: boolean;
  value: { cooked: string | null; raw: string };
}

export interface TaggedTemplateExpression extends BaseNode {
  type: 'TaggedTemplateExpression';
  tag: Expression;
  quasi: TemplateLiteral;
}

export interface MetaProperty extends BaseNode {
  type: 'MetaProperty';
  meta: Identifier;
  property: Identifier;
}

export interface ImportExpression extends BaseNode {
  type: 'ImportExpression';
  source: Expression;
  options: Expression | null;
}

export type Expression =
  | Identifier
  | Literal
  | ThisExpression
  | Super
  | ArrayExpression
  | ObjectExpression
  | FunctionExpression
  | ArrowFunctionExpression
  | ClassExpression
  | UnaryExpression
  | UpdateExpression
  | BinaryExpression
  | LogicalExpression
  | AssignmentExpression
  | ConditionalExpression
  | CallExpression
  | NewExpression
  | MemberExpression
  | ChainExpression
  | SequenceExpression
  | YieldExpression
  | AwaitExpression
  | TemplateLiteral
  | TaggedTemplateExpression
  | MetaProperty
  | ImportExpression;

// --- Patterns ----------------------------------------------------------------

export interface ObjectPattern extends BaseNode {
  type: 'ObjectPattern';
  properties: Array<Property | RestElement>;
}

export interface ArrayPattern extends BaseNode {
  type: 'ArrayPattern';
  elements: Array<Pattern | null>;
}

export interface RestElement extends BaseNode {
  type: 'RestElement';
  argument: Pattern;
}

export interface AssignmentPattern extends BaseNode {
  type: 'AssignmentPattern';
  left: Pattern;
  right: Expression;
}

export type Pattern =
  | Identifier
  | MemberExpression
  | ObjectPattern
  | ArrayPattern
  | RestElement
  | AssignmentPattern;

// --- Modules -----------------------------------------------------------------

export interface ImportAttribute extends BaseNode {
  type: 'ImportAttribute';
  key: Identifier | Literal;
  value: Literal;
}

export interface ImportDeclaration extends BaseNode {
  type: 'ImportDeclaration';
  specifiers: Array<ImportSpecifier | ImportDefaultSpecifier | ImportNamespaceSpecifier>;
  source: Literal;
  attributes: ImportAttribute[];
}

export interface ImportSpecifier extends BaseNode {
  type: 'ImportSpecifier';
  imported: Identifier | Literal;
  local: Identifier;
}

export interface ImportDefaultSpecifier extends BaseNode {
  type: 'ImportDefaultSpecifier';
  local: Identifier;
}

export interface ImportNamespaceSpecifier extends BaseNode {
  type: 'ImportNamespaceSpecifier';
  local: Identifier;
}

export interface ExportNamedDeclaration extends BaseNode {
  type: 'ExportNamedDeclaration';
  declaration: FunctionDeclaration | VariableDeclaration | ClassDeclaration | null;
  specifiers: ExportSpecifier[];
  source: Literal | null;
  attributes: ImportAttribute[];
}

export interface ExportSpecifier extends BaseNode {
  type: 'ExportSpecifier';
  local: Identifier | Literal;
  exported: Identifier | Literal;
}

export interface ExportDefaultDeclaration extends BaseNode {
  type: 'ExportDefaultDeclaration';
  declaration: FunctionDeclaration | ClassDeclaration | Expression;
}

export interface ExportAllDeclaration extends BaseNode {
  type: 'ExportAllDeclaration';
  exported: Identifier | Literal | null;
  source: Literal;
  attributes: ImportAttribute[];
}

export type ModuleDeclaration =
  | ImportDeclaration
  | ExportNamedDeclaration
  | ExportDefaultDeclaration
  | ExportAllDeclaration;

/** Any node the parser produces. */
export type Node =
  | Program
  | Statement
  | ModuleDeclaration
  | Expression
  | Pattern
  | PrivateIdentifier
  | Property
  | SpreadElement
  | SwitchCase
  | CatchClause
  | VariableDeclarator
  | ClassBody
  | MethodDefinition
  | PropertyDefinition
  | TemplateElement
  | ImportAttribute
  | ImportSpecifier
  | ImportDefaultSpecifier
  | ImportNamespaceSpecifier
  | ExportSpecifier;

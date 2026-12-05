/**
 * AST traversal for the trees produced by ./parser.
 *
 * `simple` calls a visitor for every node of a given type (children before
 * parents); `full` calls one callback for every node. Both follow the usual
 * ESTree walking rules: identifiers in binding positions, non-computed member
 * properties and non-computed keys are not visited as expressions.
 */

import type * as N from './ast';

type AnyNode = N.Node & Record<string, unknown>;

/** Visits a child node in a context such as 'Expression', 'Statement' or 'Pattern'. */
type Visit = (node: AnyNode, override?: string) => void;

type BaseFn = (node: AnyNode, c: Visit, override?: string) => void;

export type SimpleVisitors = { [type: string]: ((node: any) => void) | undefined };

const ignore: BaseFn = () => {};
const skipThrough: BaseFn = (node, c) => c(node);

function each(list: unknown, c: Visit, override?: string): void {
  for (const n of (list as Array<AnyNode | null>) ?? []) if (n) c(n, override);
}

const base: Record<string, BaseFn> = {};

base['Program'] =
  base['BlockStatement'] =
  base['StaticBlock'] =
    (node, c) => each(node.body, c, 'Statement');
base['Statement'] = skipThrough;
base['EmptyStatement'] = ignore;
base['ExpressionStatement'] =
  base['ParenthesizedExpression'] =
  base['ChainExpression'] =
    (node, c) => c(node.expression as AnyNode, 'Expression');
base['IfStatement'] = (node, c) => {
  c(node.test as AnyNode, 'Expression');
  c(node.consequent as AnyNode, 'Statement');
  if (node.alternate) c(node.alternate as AnyNode, 'Statement');
};
base['LabeledStatement'] = (node, c) => c(node.body as AnyNode, 'Statement');
base['BreakStatement'] = base['ContinueStatement'] = ignore;
base['WithStatement'] = (node, c) => {
  c(node.object as AnyNode, 'Expression');
  c(node.body as AnyNode, 'Statement');
};
base['SwitchStatement'] = (node, c) => {
  c(node.discriminant as AnyNode, 'Expression');
  each(node.cases, c);
};
base['SwitchCase'] = (node, c) => {
  if (node.test) c(node.test as AnyNode, 'Expression');
  each(node.consequent, c, 'Statement');
};
base['ReturnStatement'] =
  base['YieldExpression'] =
  base['AwaitExpression'] =
    (node, c) => {
      if (node.argument) c(node.argument as AnyNode, 'Expression');
    };
base['ThrowStatement'] = base['SpreadElement'] = (node, c) =>
  c(node.argument as AnyNode, 'Expression');
base['TryStatement'] = (node, c) => {
  c(node.block as AnyNode, 'Statement');
  if (node.handler) c(node.handler as AnyNode);
  if (node.finalizer) c(node.finalizer as AnyNode, 'Statement');
};
base['CatchClause'] = (node, c) => {
  if (node.param) c(node.param as AnyNode, 'Pattern');
  c(node.body as AnyNode, 'Statement');
};
base['WhileStatement'] = base['DoWhileStatement'] = (node, c) => {
  c(node.test as AnyNode, 'Expression');
  c(node.body as AnyNode, 'Statement');
};
base['ForStatement'] = (node, c) => {
  if (node.init) c(node.init as AnyNode, 'ForInit');
  if (node.test) c(node.test as AnyNode, 'Expression');
  if (node.update) c(node.update as AnyNode, 'Expression');
  c(node.body as AnyNode, 'Statement');
};
base['ForInStatement'] = base['ForOfStatement'] = (node, c) => {
  c(node.left as AnyNode, 'ForInit');
  c(node.right as AnyNode, 'Expression');
  c(node.body as AnyNode, 'Statement');
};
base['ForInit'] = (node, c) => {
  if (node.type === 'VariableDeclaration') c(node);
  else c(node, 'Expression');
};
base['DebuggerStatement'] = ignore;

base['FunctionDeclaration'] = (node, c) => c(node, 'Function');
base['VariableDeclaration'] = (node, c) => each(node.declarations, c);
base['VariableDeclarator'] = (node, c) => {
  c(node.id as AnyNode, 'Pattern');
  if (node.init) c(node.init as AnyNode, 'Expression');
};

base['Function'] = (node, c) => {
  if (node.id) c(node.id as AnyNode, 'Pattern');
  each(node.params, c, 'Pattern');
  c(node.body as AnyNode, node.expression ? 'Expression' : 'Statement');
};

base['Pattern'] = (node, c) => {
  if (node.type === 'Identifier') c(node, 'VariablePattern');
  else if (node.type === 'MemberExpression') c(node, 'MemberPattern');
  else c(node);
};
base['VariablePattern'] = ignore;
base['MemberPattern'] = skipThrough;
base['RestElement'] = (node, c) => c(node.argument as AnyNode, 'Pattern');
base['ArrayPattern'] = (node, c) => each(node.elements, c, 'Pattern');
base['ObjectPattern'] = (node, c) => {
  for (const prop of node.properties as AnyNode[]) {
    if (prop.type === 'Property') {
      if (prop.computed) c(prop.key as AnyNode, 'Expression');
      c(prop.value as AnyNode, 'Pattern');
    } else if (prop.type === 'RestElement') {
      c(prop.argument as AnyNode, 'Pattern');
    }
  }
};

base['Expression'] = skipThrough;
base['ThisExpression'] = base['Super'] = base['MetaProperty'] = ignore;
base['ArrayExpression'] = (node, c) => each(node.elements, c, 'Expression');
base['ObjectExpression'] = (node, c) => each(node.properties, c);
base['FunctionExpression'] = base['ArrowFunctionExpression'] = base['FunctionDeclaration'];
base['SequenceExpression'] = (node, c) => each(node.expressions, c, 'Expression');
base['TemplateLiteral'] = (node, c) => {
  each(node.quasis, c);
  each(node.expressions, c, 'Expression');
};
base['TemplateElement'] = ignore;
base['UnaryExpression'] = base['UpdateExpression'] = (node, c) =>
  c(node.argument as AnyNode, 'Expression');
base['BinaryExpression'] = base['LogicalExpression'] = (node, c) => {
  c(node.left as AnyNode, 'Expression');
  c(node.right as AnyNode, 'Expression');
};
base['AssignmentExpression'] = base['AssignmentPattern'] = (node, c) => {
  c(node.left as AnyNode, 'Pattern');
  c(node.right as AnyNode, 'Expression');
};
base['ConditionalExpression'] = (node, c) => {
  c(node.test as AnyNode, 'Expression');
  c(node.consequent as AnyNode, 'Expression');
  c(node.alternate as AnyNode, 'Expression');
};
base['NewExpression'] = base['CallExpression'] = (node, c) => {
  c(node.callee as AnyNode, 'Expression');
  each(node.arguments, c, 'Expression');
};
base['MemberExpression'] = (node, c) => {
  c(node.object as AnyNode, 'Expression');
  if (node.computed) c(node.property as AnyNode, 'Expression');
};
base['ExportNamedDeclaration'] = base['ExportDefaultDeclaration'] = (node, c) => {
  const decl = node.declaration as AnyNode | null;
  if (decl) {
    c(
      decl,
      node.type === 'ExportNamedDeclaration' || (decl as { id?: unknown }).id
        ? 'Statement'
        : 'Expression'
    );
  }
  if (node.source) c(node.source as AnyNode, 'Expression');
};
base['ExportAllDeclaration'] = (node, c) => {
  if (node.exported) c(node.exported as AnyNode);
  c(node.source as AnyNode, 'Expression');
};
base['ImportDeclaration'] = (node, c) => {
  each(node.specifiers, c);
  c(node.source as AnyNode, 'Expression');
};
base['ImportExpression'] = (node, c) => c(node.source as AnyNode, 'Expression');
base['ImportSpecifier'] =
  base['ImportDefaultSpecifier'] =
  base['ImportNamespaceSpecifier'] =
  base['Identifier'] =
  base['PrivateIdentifier'] =
  base['Literal'] =
    ignore;
base['TaggedTemplateExpression'] = (node, c) => {
  c(node.tag as AnyNode, 'Expression');
  c(node.quasi as AnyNode, 'Expression');
};
base['ClassDeclaration'] = base['ClassExpression'] = (node, c) => c(node, 'Class');
base['Class'] = (node, c) => {
  if (node.id) c(node.id as AnyNode, 'Pattern');
  if (node.superClass) c(node.superClass as AnyNode, 'Expression');
  c(node.body as AnyNode);
};
base['ClassBody'] = (node, c) => each(node.body, c);
base['MethodDefinition'] =
  base['PropertyDefinition'] =
  base['Property'] =
    (node, c) => {
      if (node.computed) c(node.key as AnyNode, 'Expression');
      if (node.value) c(node.value as AnyNode, 'Expression');
    };

function baseFor(type: string): BaseFn {
  const fn = base[type];
  if (!fn) throw new Error(`Unknown node type: ${type}`);
  return fn;
}

/**
 * Call `visitors[type](node)` for every node, children first. A visitor keyed
 * by a context name ('Expression', 'Statement', 'Pattern', 'Function',
 * 'Class') runs for every node visited in that context.
 */
export function simple(node: N.Node, visitors: SimpleVisitors): void {
  const c: Visit = (n, override) => {
    const type = override ?? n.type;
    baseFor(type)(n, c);
    const visitor = visitors[type];
    if (visitor) visitor(n);
  };
  c(node as AnyNode);
}

/** Call `callback(node)` once for every node in the tree, children first. */
export function full(node: N.Node, callback: (node: N.Node, override?: string) => void): void {
  let last: AnyNode | undefined;
  const c: Visit = (n, override) => {
    const type = override ?? n.type;
    baseFor(type)(n, c);
    if (last !== n) {
      callback(n, type);
      last = n;
    }
  };
  c(node as AnyNode);
}

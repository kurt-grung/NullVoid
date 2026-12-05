/**
 * Minimal command-line framework on top of node:util parseArgs.
 * Replaces `commander` with the subset of its API the CLI uses: nested
 * commands, typed arguments, value / boolean / negated (`--no-x`) options,
 * hidden options, defaults, generated help and `-V, --version`.
 *
 * Unlike commander's default, options belong to the command they are declared
 * on: `nullvoid scan -f text` sets `-f` for `scan`, not for the root command.
 */

import { parseArgs, type ParseArgsConfig } from 'util';

type OptionValue = string | boolean | undefined;
// Actions declare their own argument and option types, as with commander.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type OptionValues = Record<string, any>;
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type ActionHandler = (this: Command, ...args: any[]) => void | Promise<void>;

function camelCase(name: string): string {
  return name.replace(/-([a-z])/g, (_, c: string) => c.toUpperCase());
}

/** Wrap `text` to `width` columns, indenting continuation lines by `indent`. */
function wrap(text: string, width: number, indent: number): string {
  // Keep lines under `width`, as commander does (79 columns on an 80-column terminal).
  const avail = width - 1 - indent;
  if (avail < 40) return text;
  const words = text.split(/\s+/).filter(Boolean);
  const lines: string[] = [];
  let line = '';
  for (const word of words) {
    if (line && line.length + 1 + word.length > avail) {
      lines.push(line);
      line = word;
    } else {
      line = line ? `${line} ${word}` : word;
    }
  }
  if (line) lines.push(line);
  return lines.join(`\n${' '.repeat(indent)}`);
}

export class Option {
  readonly flags: string;
  readonly description: string;
  readonly short: string | undefined;
  readonly long: string;
  /** Takes a value (`<value>`) rather than being a boolean flag. */
  readonly takesValue: boolean;
  /** Declared as `--no-x`: sets `x` to false, default true. */
  readonly negate: boolean;
  defaultValue: OptionValue;
  hidden = false;

  constructor(flags: string, description = '') {
    this.flags = flags;
    this.description = description;
    const m = /^(?:-([A-Za-z0-9]),\s*)?--([A-Za-z0-9][\w-]*)(?:\s+[<[]([^>\]]+)[>\]])?$/.exec(
      flags.trim()
    );
    if (!m) throw new Error(`Unsupported option flags: ${flags}`);
    this.short = m[1];
    this.long = m[2] as string;
    this.takesValue = m[3] !== undefined;
    this.negate = this.long.startsWith('no-') && !this.takesValue;
  }

  /** Key in the parsed options object, e.g. `--max-dir-depth` → `maxDirDepth`. */
  attributeName(): string {
    return camelCase(this.negate ? this.long.slice(3) : this.long);
  }

  default(value: OptionValue): this {
    this.defaultValue = value;
    return this;
  }

  hideHelp(hide = true): this {
    this.hidden = hide;
    return this;
  }
}

interface Argument {
  name: string;
  description: string;
  required: boolean;
  defaultValue: string | undefined;
}

class CliError extends Error {}

export class Command {
  private _name: string;
  private _description = '';
  private _version: string | undefined;
  private readonly _options: Option[] = [];
  private readonly _arguments: Argument[] = [];
  private readonly _commands: Command[] = [];
  private _action: ActionHandler | undefined;
  private _parent: Command | undefined;
  private _opts: OptionValues = {};
  /** Positional arguments of the last parse. */
  args: string[] = [];

  constructor(name = '') {
    this._name = name;
  }

  name(): string;
  name(name: string): this;
  name(name?: string): string | this {
    if (name === undefined) return this._name;
    this._name = name;
    return this;
  }

  description(): string;
  description(text: string): this;
  description(text?: string): string | this {
    if (text === undefined) return this._description;
    this._description = text;
    return this;
  }

  version(version: string): this {
    this._version = version;
    return this;
  }

  /** Add a subcommand, e.g. `command('dedup [input] [output]')`. Returns the subcommand. */
  command(nameAndArgs: string): Command {
    const [name, ...args] = nameAndArgs.trim().split(/\s+/);
    const cmd = new Command(name);
    cmd._parent = this;
    for (const arg of args) cmd.argument(arg);
    this._commands.push(cmd);
    return cmd;
  }

  /** Declare a positional argument: `<required>` or `[optional]`. */
  argument(spec: string, description = '', defaultValue?: string): this {
    const m = /^([<[])([\w-]+)[>\]]$/.exec(spec.trim());
    if (!m) throw new Error(`Unsupported argument: ${spec}`);
    this._arguments.push({
      name: m[2] as string,
      description,
      required: m[1] === '<',
      defaultValue,
    });
    return this;
  }

  option(flags: string, description = '', defaultValue?: OptionValue): this {
    return this.addOption(new Option(flags, description).default(defaultValue));
  }

  addOption(option: Option): this {
    this._options.push(option);
    return this;
  }

  action(fn: ActionHandler): this {
    this._action = fn;
    return this;
  }

  opts<T extends OptionValues = OptionValues>(): T {
    return this._opts as T;
  }

  /** Parse `argv` (default `process.argv`) and run the matching command. */
  parse(argv: string[] = process.argv): this {
    try {
      this._run(argv.slice(2));
    } catch (error) {
      if (!(error instanceof CliError)) throw error;
      process.stderr.write(`error: ${error.message}\n`);
      process.exit(1);
    }
    return this;
  }

  // --- help -----------------------------------------------------------------

  private _fullName(): string {
    return this._parent ? `${this._parent._fullName()} ${this._name}` : this._name;
  }

  private _argsUsage(): string {
    return this._arguments.map((a) => (a.required ? `<${a.name}>` : `[${a.name}]`)).join(' ');
  }

  private _hasImplicitHelpCommand(): boolean {
    return this._commands.length > 0 && !this._action;
  }

  private _helpOptions(): Option[] {
    const list = this._options.filter((o) => !o.hidden);
    if (this._version) list.unshift(new Option('-V, --version', 'output the version number'));
    list.push(new Option('-h, --help', 'display help for command'));
    return list;
  }

  helpInformation(): string {
    const width = process.stdout.columns || 80;
    const usage = [this._fullName(), '[options]'];
    if (this._commands.length) usage.push('[command]');
    if (this._arguments.length) usage.push(this._argsUsage());

    const optionRows = this._helpOptions().map((o) => {
      let desc = o.description;
      if (o.defaultValue !== undefined && !o.negate) {
        desc += ` (default: ${JSON.stringify(o.defaultValue)})`;
      }
      return [o.flags, desc] as const;
    });
    const argRows = this._arguments
      .filter((a) => a.description)
      .map((a) => {
        const desc =
          a.defaultValue !== undefined
            ? `${a.description} (default: ${JSON.stringify(a.defaultValue)})`
            : a.description;
        return [a.name, desc] as const;
      });
    const commandRows = this._commands.map((c) => {
      const term = [c._name];
      if (c._options.some((o) => !o.hidden)) term.push('[options]');
      if (c._arguments.length) term.push(c._argsUsage());
      return [term.join(' '), c._description] as const;
    });
    if (this._hasImplicitHelpCommand()) {
      commandRows.push(['help [command]', 'display help for command'] as const);
    }

    const termWidth = Math.max(
      ...[...optionRows, ...argRows, ...commandRows].map(([t]) => t.length)
    );
    const item = ([term, desc]: readonly [string, string]): string =>
      desc ? `  ${term.padEnd(termWidth + 2)}${wrap(desc, width, termWidth + 4)}` : `  ${term}`;

    const out = [`Usage: ${usage.join(' ')}`, ''];
    if (this._description) out.push(this._description, '');
    if (argRows.length) out.push('Arguments:', ...argRows.map(item), '');
    out.push('Options:', ...optionRows.map(item), '');
    if (commandRows.length) out.push('Commands:', ...commandRows.map(item), '');
    return out.join('\n');
  }

  private _help(toStderr = false): never {
    (toStderr ? process.stderr : process.stdout).write(this.helpInformation());
    process.exit(toStderr ? 1 : 0);
  }

  // --- parsing --------------------------------------------------------------

  private _parseConfig(): NonNullable<ParseArgsConfig['options']> {
    const options: NonNullable<ParseArgsConfig['options']> = {
      help: { type: 'boolean', short: 'h' },
    };
    if (this._version) options['version'] = { type: 'boolean', short: 'V' };
    for (const o of this._options) {
      options[o.long] = {
        type: o.takesValue ? 'string' : 'boolean',
        ...(o.short && { short: o.short }),
      };
    }
    return options;
  }

  private _findOption(nameOrShort: string): Option | undefined {
    const name = nameOrShort.replace(/^-+/, '');
    return this._options.find((o) => o.long === name || o.short === name);
  }

  private _findCommand(name: string | undefined): Command | undefined {
    return name === undefined ? undefined : this._commands.find((c) => c._name === name);
  }

  private _run(args: string[]): void {
    const config = this._parseConfig();
    const { tokens } = parseArgs({
      args,
      options: config,
      strict: false,
      allowPositionals: true,
      tokens: true,
    });

    // Help and version win over everything else, as in commander.
    const leading = tokens.filter((t) => t.kind === 'option');
    const firstPositional = tokens.find((t) => t.kind === 'positional');
    const sub =
      firstPositional?.kind === 'positional' ? this._findCommand(firstPositional.value) : undefined;
    const beforeSub =
      sub && firstPositional ? leading.filter((t) => t.index < firstPositional.index) : leading;
    if (beforeSub.some((t) => t.kind === 'option' && t.name === 'help')) this._help();
    if (this._version && beforeSub.some((t) => t.kind === 'option' && t.name === 'version')) {
      process.stdout.write(`${this._version}\n`);
      process.exit(0);
    }

    if (sub && firstPositional) {
      sub._run(args.slice(firstPositional.index + 1));
      return;
    }

    if (
      this._hasImplicitHelpCommand() &&
      firstPositional?.kind === 'positional' &&
      firstPositional.value === 'help'
    ) {
      const next = tokens.find((t) => t.kind === 'positional' && t.index > firstPositional.index);
      const target = next?.kind === 'positional' ? this._findCommand(next.value) : undefined;
      (target ?? this)._help();
    }

    let parsed: ReturnType<typeof parseArgs>;
    try {
      parsed = parseArgs({ args, options: config, strict: true, allowPositionals: true });
    } catch (error) {
      throw new CliError(this._parseErrorMessage(error as Error & { code?: string }));
    }

    const values = parsed.values as Record<string, OptionValue>;
    const opts: OptionValues = {};
    for (const o of this._options) {
      const key = o.attributeName();
      const value = values[o.long];
      if (o.negate) {
        if (value) opts[key] = false;
        else if (!(key in opts)) opts[key] = o.defaultValue ?? true;
      } else if (value !== undefined) {
        opts[key] = value;
      } else if (o.defaultValue !== undefined && !(key in opts)) {
        opts[key] = o.defaultValue;
      }
    }
    this._opts = opts;
    this.args = parsed.positionals;

    if (!this._action) {
      if (this._commands.length) {
        if (parsed.positionals.length) {
          throw new CliError(`unknown command '${parsed.positionals[0]}'`);
        }
        this._help(true);
      }
      return;
    }

    const argValues = this._arguments.map((a, i) => {
      const value = parsed.positionals[i] ?? a.defaultValue;
      if (value === undefined && a.required)
        throw new CliError(`missing required argument '${a.name}'`);
      return value;
    });
    const result = this._action.apply(this, [...argValues, opts, this]);
    if (result && typeof (result as Promise<void>).then === 'function') {
      (result as Promise<void>).catch((error: unknown) => {
        console.error(error);
        process.exit(1);
      });
    }
  }

  private _parseErrorMessage(error: Error & { code?: string }): string {
    const quoted = /'([^']+)'/.exec(error.message)?.[1] ?? '';
    if (error.code === 'ERR_PARSE_ARGS_UNKNOWN_OPTION') {
      return `unknown option '${quoted}'`;
    }
    if (error.code === 'ERR_PARSE_ARGS_INVALID_OPTION_VALUE') {
      const flag = quoted.split(/[\s,]+/).find((p) => p.startsWith('-')) ?? quoted;
      const option = this._findOption(flag);
      if (option?.takesValue) return `option '${option.flags}' argument missing`;
      if (option) return `option '${option.flags}' does not take an argument`;
    }
    return error.message;
  }
}

/** The root command, like commander's `program`. */
export const program = new Command();

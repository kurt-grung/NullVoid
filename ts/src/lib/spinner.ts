/**
 * Minimal terminal spinner. Replaces `ora` for the CLI's start / succeed / fail.
 * Writes to stderr so JSON on stdout stays clean; when stderr is not a TTY
 * (CI, pipes) it prints plain status lines instead of animating.
 */

import type { WriteStream } from 'tty';
import colors from '../colors';

const FRAMES = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
const INTERVAL_MS = 80;

export class Spinner {
  private timer: ReturnType<typeof setInterval> | null = null;
  private frame = 0;
  private readonly stream: WriteStream;
  private readonly interactive: boolean;

  constructor(
    public text: string,
    stream: WriteStream = process.stderr
  ) {
    this.stream = stream;
    this.interactive = Boolean(stream.isTTY) && !process.env['CI'];
  }

  get isSpinning(): boolean {
    return this.timer !== null;
  }

  start(text?: string): this {
    if (text !== undefined) this.text = text;
    if (!this.interactive) {
      this.stream.write(`- ${this.text}\n`);
      return this;
    }
    if (this.timer) return this;
    this.stream.write('\x1b[?25l'); // hide cursor
    this.render();
    this.timer = setInterval(() => this.render(), INTERVAL_MS);
    this.timer.unref?.();
    return this;
  }

  stop(): this {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
      this.stream.write('\r\x1b[2K\x1b[?25h'); // clear line, show cursor
    }
    return this;
  }

  succeed(text?: string): this {
    return this.finish('✔', colors.green, text);
  }

  fail(text?: string): this {
    return this.finish('✖', colors.red, text);
  }

  warn(text?: string): this {
    return this.finish('⚠', colors.yellow, text);
  }

  info(text?: string): this {
    return this.finish('ℹ', colors.blue, text);
  }

  private render(): void {
    const symbol = colors.cyan(FRAMES[this.frame % FRAMES.length] as string);
    this.frame++;
    this.stream.write(`\r\x1b[2K${symbol} ${this.text}`);
  }

  private finish(symbol: string, color: (s: string) => string, text?: string): this {
    this.stop();
    // Plain symbols when not on a terminal, as ora does.
    const mark = this.interactive ? color(symbol) : symbol;
    this.stream.write(`${mark} ${text ?? this.text}
`);
    return this;
  }
}

/** Create a spinner, like `ora(text)`. Call `.start()` to show it. */
export default function spinner(text: string): Spinner {
  return new Spinner(text);
}

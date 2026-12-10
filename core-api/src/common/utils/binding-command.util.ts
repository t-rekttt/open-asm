/**
 * Characters a bound value may hold: what hostnames, IPv4/IPv6 addresses,
 * `host:port` pairs and CIDR ranges are made of. The command is run by the
 * worker through `sh -c` (or `cmd /C` on Windows), so a value must never carry
 * shell syntax: no spaces, quotes, `;`, `|`, `&`, `$`, backticks, redirects,
 * globs (`*`, `?`) or `%`. The first character also excludes `-`, so a value
 * cannot be read as an option of the tool.
 */
const SAFE_COMMAND_VALUE = /^[A-Za-z0-9[:_][A-Za-z0-9._:[\]/-]*$/;

/** Longest value accepted: a hostname is at most 253 characters. */
const MAX_COMMAND_VALUE_LENGTH = 300;

export class UnsafeCommandValueError extends Error {
  constructor(
    readonly key: string,
    readonly value: string,
  ) {
    super(
      `Refusing to bind unsafe value for {{${key}}}: ${JSON.stringify(value)}`,
    );
    this.name = 'UnsafeCommandValueError';
  }
}

/** True when `value` can be placed in a shell command without quoting. */
export function isSafeCommandValue(value: string): boolean {
  return (
    value.length > 0 &&
    value.length <= MAX_COMMAND_VALUE_LENGTH &&
    SAFE_COMMAND_VALUE.test(value)
  );
}

/**
 * Fills the `{{key}}` placeholders of a built-in tool's command template.
 *
 * Values come from scan results (asset names reported by workers), so they
 * are untrusted. Each one is checked against {@link isSafeCommandValue};
 * an unsafe value throws {@link UnsafeCommandValueError} instead of being
 * interpolated.
 */
export default function bindingCommand(
  command: string,
  args: Record<string, string | undefined>,
): string {
  return Object.entries(args).reduce((cmd, [key, value]) => {
    if (value === undefined) return cmd;
    const text = String(value);
    if (!isSafeCommandValue(text)) {
      throw new UnsafeCommandValueError(key, text);
    }
    // A function replacement: `$&`, `$1`... in a string replacement would be
    // expanded by String.replace.
    return cmd.replace(new RegExp(`{{${key}}}`, 'g'), () => text);
  }, command);
}

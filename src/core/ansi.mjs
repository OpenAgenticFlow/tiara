/**
 * Shared terminal ANSI palette used by the firewall scanners, demos and receipt formatters.
 * `ansiPalette(false)` returns empty strings so callers can format unconditionally.
 */

const DEFAULT_CODES = Object.freeze({
  bold: "1",
  dim: "2",
  red: "1;31",
  yellow: "1;33",
  green: "1;32",
  cyan: "36",
  magenta: "1;35",
  reset: "0",
});

/**
 * Returns `{ bold, dim, red, yellow, green, cyan, magenta, reset }` escape sequences,
 * or empty strings when `color` is false. `overrides` swaps individual SGR codes for
 * modules that use a slightly different weight (e.g. plain green `32`).
 */
export function ansiPalette(color = true, overrides = {}) {
  const codes = overrides ? { ...DEFAULT_CODES, ...overrides } : DEFAULT_CODES;
  const palette = {};
  for (const [name, code] of Object.entries(codes)) {
    palette[name] = color ? `\x1b[${code}m` : "";
  }
  return palette;
}

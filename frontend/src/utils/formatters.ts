import { format, formatDistanceToNow, parseISO } from 'date-fns';

/**
 * Format an ISO date string into a human-readable date/time.
 */
export function formatDate(dateStr: string | null | undefined, pattern: string = 'MMM d, yyyy HH:mm:ss'): string {
  if (!dateStr) return 'N/A';
  try {
    const date = parseISO(dateStr);
    return format(date, pattern);
  } catch {
    return 'Invalid date';
  }
}

/**
 * Format a date string as relative time (e.g., "5 minutes ago").
 */
export function formatRelativeTime(dateStr: string | null | undefined): string {
  if (!dateStr) return 'N/A';
  try {
    const date = parseISO(dateStr);
    return formatDistanceToNow(date, { addSuffix: true });
  } catch {
    return 'Invalid date';
  }
}

/**
 * Format a duration in seconds into a human-readable string.
 */
export function formatDuration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined) return 'N/A';

  if (seconds < 1) return '<1s';
  if (seconds < 60) return `${Math.round(seconds)}s`;

  const mins = Math.floor(seconds / 60);
  const secs = Math.round(seconds % 60);

  if (mins < 60) {
    return secs > 0 ? `${mins}m ${secs}s` : `${mins}m`;
  }

  const hours = Math.floor(mins / 60);
  const remainingMins = mins % 60;

  if (hours < 24) {
    return remainingMins > 0 ? `${hours}h ${remainingMins}m` : `${hours}h`;
  }

  const days = Math.floor(hours / 24);
  const remainingHours = hours % 24;
  return remainingHours > 0 ? `${days}d ${remainingHours}h` : `${days}d`;
}

/**
 * Format an IP address for display with monospace styling hint.
 */
export function formatIP(ip: string | null | undefined): string {
  if (!ip) return 'N/A';
  return ip;
}

/**
 * Truncate text to a maximum length with ellipsis.
 */
export function truncateText(text: string | null | undefined, maxLength: number = 50): string {
  if (!text) return '';
  if (text.length <= maxLength) return text;
  return text.slice(0, maxLength) + '...';
}

/**
 * Format bytes into a human-readable size string.
 */
export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined) return 'N/A';
  if (bytes === 0) return '0 B';

  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const k = 1024;
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  const value = bytes / Math.pow(k, i);

  return `${value.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

/**
 * Format a number with comma separators.
 */
export function formatNumber(num: number | null | undefined): string {
  if (num === null || num === undefined) return '0';
  return num.toLocaleString();
}

/**
 * Format a port number for display.
 */
export function formatPort(port: number | null | undefined): string {
  if (port === null || port === undefined) return 'N/A';
  return port.toString();
}

// Code points that render invisibly or rearrange text: C0/C1 controls
// (newline and tab are handled separately), DEL, the Arabic letter mark,
// zero-width characters and directional marks, bidi embeddings/overrides,
// bidi isolates, and the BOM. Written as numbers on purpose: the source
// itself must not contain these characters.
const HIDDEN_RANGES: ReadonlyArray<readonly [number, number]> = [
  [0x00, 0x08],
  [0x0b, 0x1f],
  [0x7f, 0x9f],
  [0x061c, 0x061c],
  [0x200b, 0x200f],
  [0x202a, 0x202e],
  [0x2066, 0x2069],
  [0xfeff, 0xfeff],
];

const OPEN_ANGLE = String.fromCodePoint(0x27e8); // mathematical left angle bracket
const CLOSE_ANGLE = String.fromCodePoint(0x27e9);

function isHidden(code: number): boolean {
  return HIDDEN_RANGES.some(([lo, hi]) => code >= lo && code <= hi);
}

function describeHidden(code: number): string {
  if (code <= 0x9f) {
    return `\\x${code.toString(16).padStart(2, '0')}`;
  }
  return `${OPEN_ANGLE}U+${code.toString(16).toUpperCase().padStart(4, '0')}${CLOSE_ANGLE}`;
}

/**
 * Make attacker-supplied text safe to *read*: replace control, bidi and
 * zero-width characters with visible escapes (ESC becomes "\x1b", the
 * right-to-left override becomes "<U+202E>" in angle brackets) so a replayed
 * command cannot look different from what was actually typed.
 *
 * With `multiline` (the default) CRLF becomes LF and LF/tab are kept so
 * command output still lays out; without it they are escaped too, which
 * suits single-line fields and raw keystrokes.
 */
export function revealControlChars(
  text: string | null | undefined,
  { multiline = true }: { multiline?: boolean } = {}
): string {
  if (!text) return '';
  const source = multiline ? text.replace(/\r\n/g, '\n') : text;
  let out = '';
  for (const ch of source) {
    const code = ch.codePointAt(0)!;
    if (ch === '\n' || ch === '\t') {
      out += multiline ? ch : ch === '\n' ? '\\n' : '\\t';
    } else if (isHidden(code)) {
      out += describeHidden(code);
    } else {
      out += ch;
    }
  }
  return out;
}

/**
 * Return `raw` only if it is an absolute http(s) URL; anything else
 * (javascript:, data:, relative paths, garbage) yields null.
 */
export function safeExternalUrl(raw: string | null | undefined): string | null {
  if (!raw) return null;
  try {
    const url = new URL(raw);
    return url.protocol === 'http:' || url.protocol === 'https:' ? url.href : null;
  } catch {
    return null;
  }
}

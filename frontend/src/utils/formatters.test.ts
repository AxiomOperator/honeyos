import { describe, it, expect } from 'vitest';
import { revealControlChars, safeExternalUrl } from './formatters';

// Built from code points so this file contains no invisible characters.
const ESC = String.fromCodePoint(0x1b);
const DEL = String.fromCodePoint(0x7f);
const RLO = String.fromCodePoint(0x202e); // right-to-left override
const ZWSP = String.fromCodePoint(0x200b); // zero-width space
const LRI = String.fromCodePoint(0x2066); // left-to-right isolate
const OPEN = String.fromCodePoint(0x27e8);
const CLOSE = String.fromCodePoint(0x27e9);

describe('revealControlChars', () => {
  it('leaves ordinary text alone', () => {
    expect(revealControlChars('ls -la /tmp')).toBe('ls -la /tmp');
    expect(revealControlChars('')).toBe('');
    expect(revealControlChars(null)).toBe('');
  });

  it('shows ANSI escapes and DEL as \\x escapes', () => {
    expect(revealControlChars(`${ESC}[2Jclear`)).toBe('\\x1b[2Jclear');
    expect(revealControlChars(`ab${DEL}c`)).toBe('ab\\x7fc');
  });

  it('shows bidi overrides, isolates and zero-width characters by code point', () => {
    // "rm -rf /" disguised with a right-to-left override
    expect(revealControlChars(`echo ${RLO}/ fr- mr`)).toBe(`echo ${OPEN}U+202E${CLOSE}/ fr- mr`);
    expect(revealControlChars(`a${ZWSP}b`)).toBe(`a${OPEN}U+200B${CLOSE}b`);
    expect(revealControlChars(`${LRI}x`)).toBe(`${OPEN}U+2066${CLOSE}x`);
  });

  it('keeps newlines and tabs in multiline mode, normalising CRLF', () => {
    expect(revealControlChars('a\r\nb\tc')).toBe('a\nb\tc');
    // A lone CR (used to overwrite a line on a terminal) stays visible.
    expect(revealControlChars('safe\rEVIL')).toBe('safe\\x0dEVIL');
  });

  it('escapes newlines and tabs in single-line mode', () => {
    expect(revealControlChars('ls\r\n', { multiline: false })).toBe('ls\\x0d\\n');
    expect(revealControlChars('a\tb', { multiline: false })).toBe('a\\tb');
  });

  it('handles astral characters without splitting surrogate pairs', () => {
    expect(revealControlChars('flag \u{1F1FA}\u{1F1F8}')).toBe('flag \u{1F1FA}\u{1F1F8}');
  });
});

describe('safeExternalUrl', () => {
  it('accepts http and https URLs', () => {
    expect(safeExternalUrl('https://threatfox.abuse.ch/ioc/1/')).toBe('https://threatfox.abuse.ch/ioc/1/');
    expect(safeExternalUrl('http://example.com')).toBe('http://example.com/');
  });

  it.each([
    'javascript:alert(1)',
    'JAVASCRIPT:alert(1)',
    'data:text/html,<script>alert(1)</script>',
    'vbscript:msgbox',
    'file:///etc/passwd',
    '/relative/path',
    'not a url',
    '',
    null,
    undefined,
  ])('rejects %j', (value) => {
    expect(safeExternalUrl(value)).toBeNull();
  });
});

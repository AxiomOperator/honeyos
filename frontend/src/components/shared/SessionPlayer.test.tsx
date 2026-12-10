import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, it, expect } from 'vitest';
import SessionPlayer, { keystrokesToText } from './SessionPlayer';

const ESC = String.fromCodePoint(0x1b);
const RLO = String.fromCodePoint(0x202e);
const OPEN = String.fromCodePoint(0x27e8);
const CLOSE = String.fromCodePoint(0x27e9);

describe('keystrokesToText', () => {
  it('joins {key, timestamp} records by key', () => {
    expect(
      keystrokesToText([
        { key: 'l', timestamp: '2026-01-01T00:00:00Z' },
        { key: 's', timestamp: '2026-01-01T00:00:01Z' },
      ])
    ).toBe('ls');
  });

  it('accepts legacy bare-string keystrokes', () => {
    expect(keystrokesToText(['i', 'd'])).toBe('id');
  });

  it('handles an empty or missing recording', () => {
    expect(keystrokesToText(null)).toBe('');
    expect(keystrokesToText([])).toBe('');
  });
});

describe('SessionPlayer', () => {
  it('renders recorded keystrokes as text, not [object Object]', () => {
    render(
      <SessionPlayer
        commands={[]}
        keystrokes={[
          { key: 'w', timestamp: '2026-01-01T00:00:00Z' },
          { key: 'h', timestamp: '2026-01-01T00:00:00Z' },
          { key: 'o', timestamp: '2026-01-01T00:00:00Z' },
          { key: '\r', timestamp: '2026-01-01T00:00:00Z' },
        ]}
      />
    );
    const raw = screen.getByTestId('raw-keystrokes');
    expect(raw.textContent).toBe('who\\x0d');
    expect(raw.textContent).not.toContain('[object Object]');
  });

  it('shows control and bidi characters in replayed commands and output', async () => {
    const user = userEvent.setup();
    render(
      <SessionPlayer
        commands={[
          {
            timestamp: '2026-01-01T00:00:00Z',
            command: `echo ${RLO}hello`,
            output: `${ESC}[31mred${ESC}[0m\r\nline2`,
          },
        ]}
      />
    );

    // Skip jumps straight to the last command.
    await user.click(screen.getByRole('button', { name: /skip/i }));

    expect(screen.getByTestId('replay-command').textContent).toBe(`echo ${OPEN}U+202E${CLOSE}hello`);
    expect(screen.getByTestId('replay-output').textContent).toBe('\\x1b[31mred\\x1b[0m\nline2');
  });

  it('hides the keystroke panel when nothing was recorded', () => {
    render(<SessionPlayer commands={[]} keystrokes={[]} />);
    expect(screen.queryByTestId('raw-keystrokes')).toBeNull();
  });
});

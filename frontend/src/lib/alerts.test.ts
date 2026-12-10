import { describe, it, expect } from 'vitest';
import { MASK, describeAlertConfig } from './alerts';

describe('describeAlertConfig', () => {
  it('masks credential fields', () => {
    const shown = Object.fromEntries(
      describeAlertConfig({
        webhook_url: 'https://hooks.slack.com/services/T000/B000/XXXX',
        secret: 's3cret',
        password: 'hunter2',
        smtp_password: 'pw',
        headers: { Authorization: 'Bearer abc' },
        channel: '#alerts',
      })
    );
    expect(shown.webhook_url).toBe(MASK);
    expect(shown.secret).toBe(MASK);
    expect(shown.password).toBe(MASK);
    expect(shown.smtp_password).toBe(MASK);
    expect(shown.headers).toBe(MASK);
    expect(shown.channel).toBe('#alerts');
  });

  it('reduces a generic webhook URL to its origin', () => {
    const shown = Object.fromEntries(
      describeAlertConfig({ url: 'https://example.com/hook?token=abc123' })
    );
    expect(shown.url).toBe('https://example.com/…');
    expect(shown.url).not.toContain('abc123');
  });

  it('masks an unparseable URL rather than showing it', () => {
    const shown = Object.fromEntries(describeAlertConfig({ url: 'not a url token=abc' }));
    expect(shown.url).toBe(MASK);
  });

  it('handles a missing config', () => {
    expect(describeAlertConfig(null)).toEqual([]);
  });
});

import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { Alert, AlertChannels } from '@/lib/api';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return { ...actual, createAlert: vi.fn(), updateAlert: vi.fn() };
});

import { createAlert, updateAlert } from '@/lib/api';
import AlertFormModal from './AlertFormModal';
import { formToConfig } from '@/lib/alertForm';

const MASK = '••••••••';

const channels: AlertChannels = {
  types: [
    { type: 'ntfy', required: ['topic'], optional: ['server', 'token', 'priority'], secret_fields: ['token', 'topic'] },
    { type: 'pushover', required: ['user_key', 'app_token'], optional: ['device', 'sound', 'priority'], secret_fields: ['app_token', 'user_key'] },
    { type: 'discord', required: ['webhook_url'], optional: ['username'], secret_fields: ['webhook_url'] },
  ],
  builtin_notifications: ['internal_contact', 'incident_opened', 'incident_escalated'],
};

const saved: Alert = {
  id: 'al-1',
  name: 'Phone',
  enabled: true,
  alert_type: 'ntfy',
  config: { topic: MASK, server: 'https://ntfy.example', token: MASK },
  conditions: {},
  last_sent: null,
  send_count: 0,
};

describe('AlertFormModal', () => {
  beforeEach(() => vi.clearAllMocks());

  it('keeps masked secrets the user did not change', async () => {
    const user = userEvent.setup();
    vi.mocked(updateAlert).mockResolvedValue(saved);
    const onSaved = vi.fn();
    render(<AlertFormModal channels={channels} alert={saved} readOnly={false} onClose={vi.fn()} onSaved={onSaved} />);

    // The secret inputs start empty; the mask is only a placeholder.
    expect(screen.getByLabelText(/^Topic/)).toHaveValue('');
    await user.clear(screen.getByLabelText(/^Server/));
    await user.type(screen.getByLabelText(/^Server/), 'https://ntfy.other');
    await user.click(screen.getByRole('button', { name: 'Save Changes' }));

    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    const [, payload] = vi.mocked(updateAlert).mock.calls[0];
    expect(payload.config).toEqual({ topic: MASK, server: 'https://ntfy.other', token: MASK });
  });

  it('sends a new value when a secret is retyped, and can turn built-in notifications off', async () => {
    const user = userEvent.setup();
    vi.mocked(updateAlert).mockResolvedValue(saved);
    render(<AlertFormModal channels={channels} alert={saved} readOnly={false} onClose={vi.fn()} onSaved={vi.fn()} />);

    await user.type(screen.getByLabelText(/^Topic/), 'new-topic-123');
    await user.click(screen.getByLabelText(/built-in notifications/i));
    await user.click(screen.getByRole('button', { name: 'Save Changes' }));

    await waitFor(() => expect(updateAlert).toHaveBeenCalled());
    const [, payload] = vi.mocked(updateAlert).mock.calls[0];
    expect(payload.config).toMatchObject({ topic: 'new-topic-123', token: MASK });
    expect(payload.conditions).toEqual({ builtin_notifications: false });
  });

  it('creates a Pushover channel from the fields the backend lists', async () => {
    const user = userEvent.setup();
    vi.mocked(createAlert).mockResolvedValue(saved);
    render(<AlertFormModal channels={channels} alert={null} readOnly={false} onClose={vi.fn()} onSaved={vi.fn()} />);

    await user.type(screen.getByLabelText('Alert Name'), 'Pager');
    await user.click(screen.getByRole('button', { name: /pushover/i }));
    await user.type(screen.getByLabelText(/^User key/), 'ukey');
    await user.type(screen.getByLabelText(/^Application token/), 'atok');
    await user.click(screen.getByRole('button', { name: 'Create Alert' }));

    await waitFor(() => expect(createAlert).toHaveBeenCalled());
    expect(vi.mocked(createAlert).mock.calls[0][0]).toMatchObject({
      name: 'Pager',
      alert_type: 'pushover',
      config: { user_key: 'ukey', app_token: 'atok' },
      conditions: {},
    });
  });
});

describe('formToConfig', () => {
  it('refuses a blank required field that has no saved value', () => {
    expect(() => formToConfig({ topic: '' }, channels.types[0], null)).toThrow(/Topic is required/);
  });
});

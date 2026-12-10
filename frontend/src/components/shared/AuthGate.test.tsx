import { render, screen, waitFor, act } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { AuthStatus } from '@/lib/api';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    getAuthStatus: vi.fn(),
    authLogin: vi.fn(),
    authSetup: vi.fn(),
  };
});

// next/image needs Next's runtime config; a plain <img> is enough here.
vi.mock('next/image', () => ({
  // eslint-disable-next-line @next/next/no-img-element, jsx-a11y/alt-text
  default: (props: Record<string, unknown>) => <img {...(props as object)} />,
}));

import { getAuthStatus, authLogin, authSetup } from '@/lib/api';
import { useStore } from '@/stores/useStore';
import AuthGate from './AuthGate';

const mockedStatus = vi.mocked(getAuthStatus);
const mockedLogin = vi.mocked(authLogin);
const mockedSetup = vi.mocked(authSetup);

function status(overrides: Partial<AuthStatus>): AuthStatus {
  return { has_admin: true, authenticated: false, read_only: false, ...overrides };
}

describe('AuthGate', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    useStore.setState({ readOnly: false, authRequired: false });
  });

  it('sets read-only mode after a password login (not only on page load)', async () => {
    const user = userEvent.setup();
    mockedStatus
      .mockResolvedValueOnce(status({ read_only: true, readonly_password: 'demo1234' }))
      .mockResolvedValue(status({ authenticated: true, read_only: true }));
    mockedLogin.mockResolvedValue(undefined);

    render(
      <AuthGate>
        <p>dashboard</p>
      </AuthGate>
    );

    await user.type(await screen.findByLabelText('Password'), 'demo1234');
    await user.click(screen.getByRole('button', { name: 'Sign In' }));

    expect(await screen.findByText('dashboard')).toBeInTheDocument();
    expect(mockedLogin).toHaveBeenCalledWith('demo1234');
    expect(useStore.getState().readOnly).toBe(true);
  });

  it('requires the setup token on first run and sends it with the password', async () => {
    const user = userEvent.setup();
    mockedStatus
      .mockResolvedValueOnce(status({ has_admin: false }))
      .mockResolvedValue(status({ authenticated: true }));
    mockedSetup.mockResolvedValue(undefined);

    render(
      <AuthGate>
        <p>dashboard</p>
      </AuthGate>
    );

    await user.type(await screen.findByLabelText('Password'), 'correct horse');
    await user.type(screen.getByLabelText('Confirm Password'), 'correct horse');
    await user.click(screen.getByRole('button', { name: 'Create Account' }));

    // No token yet: refused client-side, nothing sent.
    expect(await screen.findByRole('alert')).toHaveTextContent(/setup token/i);
    expect(mockedSetup).not.toHaveBeenCalled();

    await user.type(screen.getByLabelText('Setup Token'), ' tok-123 ');
    await user.click(screen.getByRole('button', { name: 'Create Account' }));

    expect(await screen.findByText('dashboard')).toBeInTheDocument();
    expect(mockedSetup).toHaveBeenCalledWith('correct horse', 'tok-123');
  });

  it('returns to the sign-in screen when an API call reports a 401', async () => {
    mockedStatus
      .mockResolvedValueOnce(status({ authenticated: true }))
      .mockResolvedValue(status({ authenticated: false }));

    render(
      <AuthGate>
        <p>dashboard</p>
      </AuthGate>
    );
    expect(await screen.findByText('dashboard')).toBeInTheDocument();

    act(() => {
      useStore.getState().setAuthRequired(true);
    });

    await waitFor(() => expect(screen.queryByText('dashboard')).toBeNull());
    expect(screen.getByRole('button', { name: 'Sign In' })).toBeInTheDocument();
  });
});

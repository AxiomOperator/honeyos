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
    authLogin2fa: vi.fn(),
    authSetup: vi.fn(),
  };
});

// next/image needs Next's runtime config; a plain <img> is enough here.
vi.mock('next/image', () => ({
  // eslint-disable-next-line @next/next/no-img-element, jsx-a11y/alt-text
  default: (props: Record<string, unknown>) => <img {...(props as object)} />,
}));

import { getAuthStatus, authLogin, authLogin2fa, authSetup, AuthError } from '@/lib/api';
import { useStore } from '@/stores/useStore';
import AuthGate from './AuthGate';

const mockedStatus = vi.mocked(getAuthStatus);
const mockedLogin = vi.mocked(authLogin);
const mockedSetup = vi.mocked(authSetup);
const mockedLogin2fa = vi.mocked(authLogin2fa);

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
    mockedLogin.mockResolvedValue({ twofa_required: false });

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

  describe('two-factor sign-in', () => {
    async function reachCodeStep() {
      const user = userEvent.setup();
      mockedStatus.mockResolvedValueOnce(status({ twofa_enabled: true }));
      mockedLogin.mockResolvedValue({ twofa_required: true, challenge: 'chal-1' });
      render(
        <AuthGate>
          <p>dashboard</p>
        </AuthGate>
      );
      await user.type(await screen.findByLabelText('Password'), 'hunter22');
      await user.click(screen.getByRole('button', { name: 'Sign In' }));
      return user;
    }

    it('asks for a one-time code after the password and sends it with the challenge', async () => {
      const user = await reachCodeStep();
      const codeInput = await screen.findByLabelText('Authentication code');
      expect(codeInput).toHaveAttribute('autocomplete', 'one-time-code');
      expect(screen.queryByText('dashboard')).toBeNull();

      mockedStatus.mockResolvedValue(status({ authenticated: true }));
      mockedLogin2fa.mockResolvedValue({ recovery_codes_remaining: 10 });
      await user.type(codeInput, '123 456');
      await user.click(screen.getByRole('button', { name: 'Verify' }));

      expect(await screen.findByText('dashboard')).toBeInTheDocument();
      expect(mockedLogin2fa).toHaveBeenCalledWith('chal-1', { code: '123456' });
    });

    it('can use a recovery code instead', async () => {
      const user = await reachCodeStep();
      await user.click(await screen.findByRole('button', { name: 'Use a recovery code' }));
      mockedStatus.mockResolvedValue(status({ authenticated: true }));
      mockedLogin2fa.mockResolvedValue({ recovery_codes_remaining: 9 });
      await user.type(screen.getByLabelText('Recovery code'), ' abcde-12345 ');
      await user.click(screen.getByRole('button', { name: 'Verify' }));

      expect(await screen.findByText('dashboard')).toBeInTheDocument();
      expect(mockedLogin2fa).toHaveBeenCalledWith('chal-1', { recovery_code: 'abcde-12345' });
    });

    it('shows an invalid code error and stays on the code step', async () => {
      const user = await reachCodeStep();
      mockedLogin2fa.mockRejectedValue(new AuthError('Invalid authentication code', 401, 'invalid_code'));
      await user.type(await screen.findByLabelText('Authentication code'), '000000');
      await user.click(screen.getByRole('button', { name: 'Verify' }));

      expect(await screen.findByRole('alert')).toHaveTextContent(/not valid/i);
      expect(screen.getByLabelText('Authentication code')).toBeInTheDocument();
    });

    it('shows the throttle message on 429', async () => {
      const user = await reachCodeStep();
      mockedLogin2fa.mockRejectedValue(new AuthError('Too many attempts. Try again in 60 seconds.', 429, 'too_many_attempts'));
      await user.type(await screen.findByLabelText('Authentication code'), '000000');
      await user.click(screen.getByRole('button', { name: 'Verify' }));

      expect(await screen.findByRole('alert')).toHaveTextContent(/too many attempts/i);
    });

    it('goes back to the password step when the challenge expired', async () => {
      const user = await reachCodeStep();
      mockedLogin2fa.mockRejectedValue(new AuthError('The login has expired.', 401, 'challenge_expired'));
      await user.type(await screen.findByLabelText('Authentication code'), '123456');
      await user.click(screen.getByRole('button', { name: 'Verify' }));

      expect(await screen.findByLabelText('Password')).toBeInTheDocument();
      expect(screen.getByRole('alert')).toHaveTextContent(/password again/i);
    });
  });
});

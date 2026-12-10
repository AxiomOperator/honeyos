'use client';

import React, { useCallback, useEffect, useId, useState } from 'react';
import Image from 'next/image';
import { getAuthStatus, authSetup, authLogin } from '@/lib/api';
import { useStore } from '@/stores/useStore';

type AuthState = 'loading' | 'needs_setup' | 'needs_login' | 'authenticated';

interface AuthOutcome {
  state: Exclude<AuthState, 'loading'>;
  readonlyPassword?: string;
  setupTokenRequired?: boolean;
}

/**
 * Ask the backend where we stand. Every route into the app (first load,
 * login, setup, an API 401) goes through here, so read-only mode is always
 * taken from the server rather than assumed.
 */
async function resolveAuth(): Promise<AuthOutcome> {
  try {
    const status = await getAuthStatus();
    const store = useStore.getState();
    store.setReadOnly(status.read_only);
    if (!status.has_admin) {
      // Ask for the token unless the backend says it is not needed.
      return { state: 'needs_setup', setupTokenRequired: status.setup_token_required !== false };
    }
    if (!status.authenticated) {
      return { state: 'needs_login', readonlyPassword: status.readonly_password };
    }
    store.setAuthRequired(false);
    return { state: 'authenticated' };
  } catch {
    return { state: 'needs_login' };
  }
}

export default function AuthGate({ children }: { children: React.ReactNode }) {
  const [state, setState] = useState<AuthState>('loading');
  const [readonlyPassword, setReadonlyPassword] = useState<string | undefined>();
  const [setupTokenRequired, setSetupTokenRequired] = useState(true);
  // Set by the store when any API call gets a 401 (session expired/revoked).
  const authRequired = useStore((s) => s.authRequired);
  // Bumped after a successful login or setup to re-check status.
  const [checkNonce, setCheckNonce] = useState(0);

  useEffect(() => {
    let cancelled = false;
    resolveAuth().then((outcome) => {
      if (cancelled) return;
      setReadonlyPassword(outcome.readonlyPassword);
      setSetupTokenRequired(outcome.setupTokenRequired ?? true);
      setState(outcome.state);
    });
    return () => {
      cancelled = true;
    };
  }, [authRequired, checkNonce]);

  const recheck = useCallback(() => setCheckNonce((n) => n + 1), []);

  if (state === 'loading') {
    return (
      <div className="flex items-center justify-center min-h-screen bg-[#0a0a0f]" role="status" aria-label="Loading">
        <div className="inline-block w-8 h-8 border-2 border-amber-500/30 border-t-amber-500 rounded-full animate-spin" />
      </div>
    );
  }

  if (state === 'needs_setup') {
    return <SetupScreen onComplete={recheck} tokenRequired={setupTokenRequired} />;
  }

  if (state === 'needs_login') {
    return <LoginScreen onComplete={recheck} readonlyPassword={readonlyPassword} />;
  }

  return <>{children}</>;
}

// ---------------------------------------------------------------------------
// Shared pieces
// ---------------------------------------------------------------------------

function Logo() {
  return (
    <>
      <Image
        src="/images/logo-icon.png"
        alt=""
        width={48}
        height={48}
        className="mb-4"
      />
      <Image
        src="/images/logo-text-white.png"
        alt="HoneyOS"
        width={140}
        height={32}
      />
    </>
  );
}

function FormError({ message }: { message: string }) {
  if (!message) return null;
  return (
    <p role="alert" className="text-sm text-red-400 bg-red-500/10 border border-red-500/20 rounded-lg px-3 py-2">
      {message}
    </p>
  );
}

// ---------------------------------------------------------------------------
// Setup Screen
// ---------------------------------------------------------------------------

function SetupScreen({
  onComplete,
  tokenRequired,
}: {
  onComplete: () => void;
  tokenRequired: boolean;
}) {
  const [setupToken, setSetupToken] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const ids = {
    token: useId(),
    tokenHint: useId(),
    password: useId(),
    confirm: useId(),
  };

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError('');

    if (tokenRequired && !setupToken.trim()) {
      setError('Enter the setup token from the backend logs');
      return;
    }
    if (password.length < 8) {
      setError('Password must be at least 8 characters');
      return;
    }
    if (password !== confirm) {
      setError('Passwords do not match');
      return;
    }

    setLoading(true);
    try {
      await authSetup(password, tokenRequired ? setupToken.trim() : '');
      onComplete();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Setup failed');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="flex items-center justify-center min-h-screen bg-[#0a0a0f] px-4">
      <div className="card w-full max-w-md p-8">
        <div className="flex flex-col items-center mb-8">
          <Logo />
          <h1 className="text-xl font-semibold text-gray-100 mt-6">
            Welcome to HoneyOS
          </h1>
          <p className="text-sm text-gray-500 mt-2 text-center">
            Create a password to secure your dashboard.
          </p>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          {tokenRequired && (
          <div>
            <label htmlFor={ids.token} className="block text-sm font-medium text-gray-400 mb-1.5">
              Setup Token
            </label>
            <input
              id={ids.token}
              type="text"
              value={setupToken}
              onChange={(e) => setSetupToken(e.target.value)}
              className="input-field w-full font-mono"
              placeholder="One-time setup token"
              autoComplete="off"
              spellCheck={false}
              aria-describedby={ids.tokenHint}
              autoFocus
            />
            <p id={ids.tokenHint} className="text-xs text-gray-500 mt-1.5">
              The backend prints this one-time token in its logs on first start
              (for example <code className="text-gray-400">docker compose logs honeyos</code>).
              It proves you control the server, so someone else on the network
              cannot claim the dashboard first.
            </p>
          </div>
          )}
          <div>
            <label htmlFor={ids.password} className="block text-sm font-medium text-gray-400 mb-1.5">
              Password
            </label>
            <input
              id={ids.password}
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="input-field w-full"
              placeholder="Minimum 8 characters"
              autoComplete="new-password"
              autoFocus={!tokenRequired}
            />
          </div>
          <div>
            <label htmlFor={ids.confirm} className="block text-sm font-medium text-gray-400 mb-1.5">
              Confirm Password
            </label>
            <input
              id={ids.confirm}
              type="password"
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
              className="input-field w-full"
              placeholder="Re-enter password"
              autoComplete="new-password"
            />
          </div>

          <FormError message={error} />

          <button
            type="submit"
            disabled={loading}
            className="btn-primary w-full text-sm disabled:opacity-50"
          >
            {loading ? 'Creating Account...' : 'Create Account'}
          </button>
        </form>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Login Screen
// ---------------------------------------------------------------------------

function LoginScreen({
  onComplete,
  readonlyPassword,
}: {
  onComplete: () => void;
  readonlyPassword?: string;
}) {
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const passwordId = useId();

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setLoading(true);

    try {
      await authLogin(password);
      onComplete();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Login failed');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="flex items-center justify-center min-h-screen bg-[#0a0a0f] px-4">
      <div className="card w-full max-w-md p-8">
        <div className="flex flex-col items-center mb-8">
          <Logo />
          <h1 className="text-xl font-semibold text-gray-100 mt-6">
            Sign In
          </h1>
          <p className="text-sm text-gray-500 mt-2">
            Enter your password to access the dashboard.
          </p>
        </div>

        {readonlyPassword && (
          <div className="mb-6 p-3 rounded-lg bg-amber-500/10 border border-amber-500/20 text-sm text-amber-300 text-center">
            This instance is in read-only mode. The login password is{' '}
            <code className="font-mono font-semibold bg-amber-500/20 px-1.5 py-0.5 rounded-sm">
              {readonlyPassword}
            </code>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label htmlFor={passwordId} className="block text-sm font-medium text-gray-400 mb-1.5">
              Password
            </label>
            <input
              id={passwordId}
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="input-field w-full"
              placeholder="Enter your password"
              autoComplete="current-password"
              autoFocus
            />
          </div>

          <FormError message={error} />

          <button
            type="submit"
            disabled={loading}
            className="btn-primary w-full text-sm disabled:opacity-50"
          >
            {loading ? 'Signing In...' : 'Sign In'}
          </button>
        </form>
      </div>
    </div>
  );
}

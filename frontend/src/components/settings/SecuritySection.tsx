'use client';

import React, { useCallback, useEffect, useId, useState } from 'react';
import { AlertTriangle, CheckCircle, Download, KeyRound, Lock, ShieldCheck } from 'lucide-react';
import clsx from 'clsx';
import { useStore } from '@/stores/useStore';
import {
  authChangePassword,
  disableTwoFactor,
  enableTwoFactor,
  getTwoFactorStatus,
  regenerateRecoveryCodes,
  startTwoFactorSetup,
} from '@/lib/api';
import type { SecondFactor, TwoFactorSetup, TwoFactorStatus } from '@/lib/api';
import CopyButton from '@/components/ui/CopyButton';
import { downloadText } from '@/lib/download';

type Result = { success: boolean; message: string } | null;

function ResultMessage({ result }: { result: Result }) {
  if (!result) return null;
  return (
    <div
      role={result.success ? 'status' : 'alert'}
      className={clsx(
        'flex items-center gap-2 text-sm px-3 py-2 rounded-lg border',
        result.success
          ? 'border-green-500/30 bg-green-500/5 text-green-400'
          : 'border-red-500/30 bg-red-500/5 text-red-400'
      )}
    >
      {result.success ? <CheckCircle className="w-4 h-4 shrink-0" aria-hidden="true" /> : <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />}
      {result.message}
    </div>
  );
}

/** The QR code as an image. The SVG is never inserted into the page as markup. */
export function QrImage({ svg }: { svg: string }) {
  return (
    // eslint-disable-next-line @next/next/no-img-element
    <img
      src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`}
      alt="QR code to scan with your authenticator app"
      width={200}
      height={200}
      className="bg-white rounded-lg p-2"
    />
  );
}

/** Ten recovery codes, shown once, with copy and download. */
export function RecoveryCodes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  const textBlock = codes.join('\n') + '\n';
  return (
    <div className="space-y-3 p-4 rounded-lg border border-amber-500/30 bg-amber-500/5">
      <p className="text-sm text-amber-300">
        Save these recovery codes somewhere safe. Each one signs you in once if you lose your
        authenticator. They are shown only now.
      </p>
      <ul className="grid grid-cols-2 gap-2 font-mono text-sm text-gray-200" aria-label="Recovery codes">
        {codes.map((c) => (
          <li key={c} className="px-3 py-1.5 rounded-md bg-[#0a0a0f] border border-[#2a2a3a] select-all">
            {c}
          </li>
        ))}
      </ul>
      <div className="flex flex-wrap items-center gap-2">
        <CopyButton text={textBlock} label="Copy codes" />
        <button
          type="button"
          onClick={() => downloadText('honeyos-recovery-codes.txt', textBlock)}
          className="btn-secondary text-xs inline-flex items-center gap-1.5"
        >
          <Download className="w-3.5 h-3.5" aria-hidden="true" />
          Download
        </button>
        <button type="button" onClick={onDone} className="btn-primary text-xs">
          I have saved them
        </button>
      </div>
    </div>
  );
}

/** A code field with a switch to a recovery code. */
function SecondFactorInput({
  value,
  onChange,
  allowRecovery,
  disabled,
}: {
  value: { recovery: boolean; text: string };
  onChange: (v: { recovery: boolean; text: string }) => void;
  allowRecovery: boolean;
  disabled?: boolean;
}) {
  const id = useId();
  return (
    <div>
      <label htmlFor={id} className="block text-sm font-medium text-gray-400 mb-1.5">
        {value.recovery ? 'Recovery code' : 'Authentication code'}
      </label>
      <input
        id={id}
        type="text"
        inputMode={value.recovery ? undefined : 'numeric'}
        autoComplete={value.recovery ? 'off' : 'one-time-code'}
        value={value.text}
        onChange={(e) => onChange({ ...value, text: e.target.value })}
        disabled={disabled}
        className="input-field w-full text-sm font-mono"
        placeholder={value.recovery ? 'xxxxx-xxxxx' : '6-digit code'}
        spellCheck={false}
      />
      {allowRecovery && (
        <button
          type="button"
          onClick={() => onChange({ recovery: !value.recovery, text: '' })}
          className="mt-1 text-xs text-gray-500 hover:text-amber-400"
          disabled={disabled}
        >
          {value.recovery ? 'Use an authenticator code' : 'Use a recovery code'}
        </button>
      )}
    </div>
  );
}

function toFactor(v: { recovery: boolean; text: string }): SecondFactor {
  return v.recovery ? { recovery_code: v.text.trim() } : { code: v.text.replace(/\s+/g, '') };
}

export default function SecuritySection() {
  const readOnly = useStore((s) => s.readOnly);
  const [status, setStatus] = useState<TwoFactorStatus | null>(null);
  const [statusError, setStatusError] = useState<string | null>(null);

  const loadStatus = useCallback(async () => {
    try {
      setStatus(await getTwoFactorStatus());
      setStatusError(null);
    } catch (err) {
      setStatusError(err instanceof Error ? err.message : 'Failed to load two-factor status');
    }
  }, []);

  useEffect(() => {
    if (readOnly) return;
    let active = true;
    getTwoFactorStatus()
      .then((s) => {
        if (active) setStatus(s);
      })
      .catch((err) => {
        if (active) setStatusError(err instanceof Error ? err.message : 'Failed to load two-factor status');
      });
    return () => {
      active = false;
    };
  }, [readOnly]);

  return (
    <div className="space-y-6">
      <TwoFactorCard status={status} statusError={statusError} readOnly={readOnly} onChanged={loadStatus} />
      <ChangePasswordCard twofaEnabled={!!status?.enabled} readOnly={readOnly} />
    </div>
  );
}

function TwoFactorCard({
  status,
  statusError,
  readOnly,
  onChanged,
}: {
  status: TwoFactorStatus | null;
  statusError: string | null;
  readOnly: boolean;
  onChanged: () => Promise<void>;
}) {
  const [setup, setSetup] = useState<TwoFactorSetup | null>(null);
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<Result>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [mode, setMode] = useState<'none' | 'disable' | 'regenerate'>('none');
  const [password, setPassword] = useState('');
  const [factor, setFactor] = useState({ recovery: false, text: '' });
  const ids = { code: useId(), password: useId() };

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setResult(null);
    try {
      await fn();
    } catch (err) {
      setResult({ success: false, message: err instanceof Error ? err.message : 'Request failed' });
    } finally {
      setBusy(false);
    }
  };

  const begin = () =>
    run(async () => {
      setSetup(await startTwoFactorSetup());
      setCode('');
    });

  const confirm = (e: React.FormEvent) => {
    e.preventDefault();
    void run(async () => {
      const res = await enableTwoFactor(code.replace(/\s+/g, ''));
      setSetup(null);
      setCodes(res.recovery_codes);
      setResult({ success: true, message: 'Two-factor sign-in is on. Other sessions were signed out.' });
      await onChanged();
    });
  };

  const submitManage = (e: React.FormEvent) => {
    e.preventDefault();
    void run(async () => {
      if (mode === 'disable') {
        await disableTwoFactor(password, toFactor(factor));
        setResult({ success: true, message: 'Two-factor sign-in is off.' });
      } else {
        const res = await regenerateRecoveryCodes(password, factor.text.replace(/\s+/g, ''));
        setCodes(res.recovery_codes);
        setResult({ success: true, message: 'New recovery codes generated. The old ones no longer work.' });
      }
      setMode('none');
      setPassword('');
      setFactor({ recovery: false, text: '' });
      await onChanged();
    });
  };

  return (
    <div className="card p-5 space-y-4">
      <h3 className="text-sm font-semibold text-gray-200 flex items-center gap-2">
        <ShieldCheck className="w-4 h-4 text-amber-500" aria-hidden="true" />
        Two-Factor Sign-In
      </h3>

      {readOnly ? (
        <p className="text-sm text-amber-400/80 bg-amber-500/5 border border-amber-500/20 rounded-lg px-3 py-2">
          Two-factor settings are unavailable in read-only mode.
        </p>
      ) : statusError ? (
        <p role="alert" className="text-sm text-red-400">{statusError}</p>
      ) : !status ? (
        <p className="text-sm text-gray-500">Loading…</p>
      ) : (
        <>
          <p className="text-sm text-gray-400">
            Status:{' '}
            {status.enabled ? (
              <span className="text-green-400 font-medium">On</span>
            ) : (
              <span className="text-gray-300 font-medium">Off</span>
            )}
            {status.enabled && (
              <span className="text-gray-500"> · {status.recovery_codes_remaining} recovery codes left</span>
            )}
          </p>

          {codes && <RecoveryCodes codes={codes} onDone={() => setCodes(null)} />}

          {!status.enabled && !setup && !codes && (
            <div>
              <p className="text-sm text-gray-500 mb-3 max-w-xl">
                Ask for a code from an authenticator app (Aegis, 1Password, Google Authenticator…)
                after the password.
              </p>
              <button type="button" onClick={begin} disabled={busy} className="btn-primary text-sm disabled:opacity-50">
                {busy ? 'Starting...' : 'Set up two-factor sign-in'}
              </button>
            </div>
          )}

          {setup && (
            <form onSubmit={confirm} className="space-y-4">
              <div className="flex flex-wrap gap-6 items-start">
                <QrImage svg={setup.qr_svg} />
                <div className="space-y-3 min-w-0 flex-1">
                  <p className="text-sm text-gray-400">
                    Scan the code with your authenticator app, or enter the secret by hand.
                  </p>
                  <div>
                    <span className="text-xs text-gray-500 uppercase tracking-wider">Secret</span>
                    <div className="flex items-center gap-2 mt-1">
                      <code className="flex-1 min-w-0 break-all text-sm font-mono text-gray-200 bg-[#0a0a0f] border border-[#2a2a3a] rounded-lg px-3 py-2 select-all">
                        {setup.secret}
                      </code>
                      <CopyButton text={setup.secret} />
                    </div>
                  </div>
                  <details>
                    <summary className="text-xs text-gray-500 cursor-pointer hover:text-gray-300">Setup URI</summary>
                    <code className="block mt-1 break-all text-xs font-mono text-gray-400 select-all">{setup.otpauth_uri}</code>
                  </details>
                  <div className="max-w-xs">
                    <label htmlFor={ids.code} className="block text-sm font-medium text-gray-400 mb-1.5">
                      Code from the app
                    </label>
                    <input
                      id={ids.code}
                      type="text"
                      inputMode="numeric"
                      autoComplete="one-time-code"
                      value={code}
                      onChange={(e) => setCode(e.target.value)}
                      className="input-field w-full font-mono tracking-widest"
                      placeholder="123456"
                    />
                  </div>
                </div>
              </div>
              <div className="flex gap-3">
                <button type="submit" disabled={busy || !code.trim()} className="btn-primary text-sm disabled:opacity-50">
                  {busy ? 'Checking...' : 'Turn on'}
                </button>
                <button type="button" onClick={() => setSetup(null)} className="btn-secondary text-sm">
                  Cancel
                </button>
              </div>
            </form>
          )}

          {status.enabled && mode === 'none' && !codes && (
            <div className="flex flex-wrap gap-2">
              <button type="button" onClick={() => setMode('regenerate')} className="btn-secondary text-sm inline-flex items-center gap-1.5">
                <KeyRound className="w-4 h-4" aria-hidden="true" />
                New recovery codes
              </button>
              <button type="button" onClick={() => setMode('disable')} className="btn-secondary text-sm text-red-400">
                Turn off
              </button>
            </div>
          )}

          {status.enabled && mode !== 'none' && (
            <form onSubmit={submitManage} className="space-y-3 max-w-md">
              <p className="text-sm text-gray-400">
                {mode === 'disable'
                  ? 'Confirm with your password and a code to turn two-factor sign-in off.'
                  : 'Confirm with your password and a code. The current recovery codes stop working.'}
              </p>
              <div>
                <label htmlFor={ids.password} className="block text-sm font-medium text-gray-400 mb-1.5">
                  Password
                </label>
                <input
                  id={ids.password}
                  type="password"
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="input-field w-full text-sm"
                />
              </div>
              <SecondFactorInput value={factor} onChange={setFactor} allowRecovery={mode === 'disable'} />
              <div className="flex gap-3">
                <button
                  type="submit"
                  disabled={busy || !password || !factor.text.trim()}
                  className="btn-primary text-sm disabled:opacity-50"
                >
                  {busy ? 'Working...' : mode === 'disable' ? 'Turn off' : 'Generate codes'}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setMode('none');
                    setPassword('');
                    setFactor({ recovery: false, text: '' });
                  }}
                  className="btn-secondary text-sm"
                >
                  Cancel
                </button>
              </div>
            </form>
          )}

          <ResultMessage result={result} />
        </>
      )}
    </div>
  );
}

function ChangePasswordCard({ twofaEnabled, readOnly }: { twofaEnabled: boolean; readOnly: boolean }) {
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [factor, setFactor] = useState({ recovery: false, text: '' });
  const [saving, setSaving] = useState(false);
  const [result, setResult] = useState<Result>(null);
  const ids = { current: useId(), next: useId(), confirm: useId() };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setResult(null);

    if (newPassword.length < 8) {
      setResult({ success: false, message: 'New password must be at least 8 characters' });
      return;
    }
    if (newPassword !== confirmPassword) {
      setResult({ success: false, message: 'New passwords do not match' });
      return;
    }
    if (twofaEnabled && !factor.text.trim()) {
      setResult({ success: false, message: 'Enter a code from your authenticator app' });
      return;
    }

    setSaving(true);
    try {
      await authChangePassword(currentPassword, newPassword, twofaEnabled ? toFactor(factor) : undefined);
      setResult({ success: true, message: 'Password changed successfully' });
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setFactor({ recovery: false, text: '' });
    } catch (err) {
      setResult({
        success: false,
        message: err instanceof Error ? err.message : 'Failed to change password',
      });
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="card p-5">
      <h3 className="text-sm font-semibold text-gray-200 mb-4 flex items-center gap-2">
        <Lock className="w-4 h-4 text-amber-500" aria-hidden="true" />
        Change Password
      </h3>
      {readOnly && (
        <p className="text-sm text-amber-400/80 bg-amber-500/5 border border-amber-500/20 rounded-lg px-3 py-2 mb-4">
          Password changes are disabled in read-only mode.
        </p>
      )}
      <form onSubmit={handleChangePassword} className="space-y-4 max-w-md">
        <div>
          <label htmlFor={ids.current} className="block text-sm font-medium text-gray-400 mb-1.5">
            Current Password
          </label>
          <input
            id={ids.current}
            autoComplete="current-password"
            type="password"
            value={currentPassword}
            onChange={(e) => setCurrentPassword(e.target.value)}
            disabled={readOnly}
            className="input-field w-full text-sm"
            placeholder="Enter current password"
          />
        </div>
        <div>
          <label htmlFor={ids.next} className="block text-sm font-medium text-gray-400 mb-1.5">
            New Password
          </label>
          <input
            id={ids.next}
            autoComplete="new-password"
            type="password"
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            disabled={readOnly}
            className="input-field w-full text-sm"
            placeholder="Minimum 8 characters"
          />
        </div>
        <div>
          <label htmlFor={ids.confirm} className="block text-sm font-medium text-gray-400 mb-1.5">
            Confirm New Password
          </label>
          <input
            id={ids.confirm}
            autoComplete="new-password"
            type="password"
            value={confirmPassword}
            onChange={(e) => setConfirmPassword(e.target.value)}
            disabled={readOnly}
            className="input-field w-full text-sm"
            placeholder="Re-enter new password"
          />
        </div>
        {twofaEnabled && (
          <SecondFactorInput value={factor} onChange={setFactor} allowRecovery disabled={readOnly} />
        )}

        <ResultMessage result={result} />

        <button type="submit" disabled={readOnly || saving} className="btn-primary text-sm disabled:opacity-50">
          {saving ? 'Changing...' : 'Change Password'}
        </button>
      </form>
    </div>
  );
}

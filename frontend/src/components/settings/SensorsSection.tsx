'use client';

import React, { useEffect, useId, useState } from 'react';
import { useShallow } from 'zustand/react/shallow';
import { Plus, RadioTower } from 'lucide-react';
import clsx from 'clsx';
import { useStore } from '@/stores/useStore';
import { getBaseUrl, registerSensor, revokeSensor } from '@/lib/api';
import type { Sensor } from '@/lib/api';
import Modal from '@/components/ui/Modal';
import CopyButton from '@/components/ui/CopyButton';
import { formatDate, formatNumber, formatRelativeTime } from '@/utils/formatters';

const MODE_TEXT: Record<string, string> = {
  standalone: 'Standalone: this HoneyOS records and shows its own events.',
  central: 'Central: remote sensors send their events here.',
  sensor: 'Sensor: this HoneyOS forwards its events to a central dashboard.',
};

export default function SensorsSection() {
  const { sensors, loading, error, fetchSensors, readOnly } = useStore(
    useShallow((s) => ({
      sensors: s.sensors,
      loading: s.sensorsLoading,
      error: s.sensorsError,
      fetchSensors: s.fetchSensors,
      readOnly: s.readOnly,
    }))
  );
  const [showRegister, setShowRegister] = useState(false);
  const [revoking, setRevoking] = useState<Sensor | null>(null);
  const [revokeError, setRevokeError] = useState<string | null>(null);
  const [revokeBusy, setRevokeBusy] = useState(false);

  useEffect(() => {
    void fetchSensors();
  }, [fetchSensors]);

  const mode = sensors?.mode ?? '';

  const doRevoke = async () => {
    if (!revoking) return;
    setRevokeBusy(true);
    setRevokeError(null);
    try {
      await revokeSensor(revoking.id);
      setRevoking(null);
      void fetchSensors();
    } catch (err) {
      setRevokeError(err instanceof Error ? err.message : 'Failed to revoke sensor');
    } finally {
      setRevokeBusy(false);
    }
  };

  return (
    <div className="card p-5 space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold text-gray-200 flex items-center gap-2">
            <RadioTower className="w-4 h-4 text-amber-500" aria-hidden="true" />
            Sensors
          </h3>
          {mode && <p className="text-xs text-gray-500 mt-1">{MODE_TEXT[mode] ?? `Mode: ${mode}`}</p>}
          {mode === 'standalone' && (
            <p className="text-xs text-gray-600 mt-1">
              Set <code className="font-mono">SENSOR_MODE=central</code> in <code className="font-mono">.env</code> to collect events from other HoneyOS installs.
            </p>
          )}
        </div>
        {mode === 'central' && (
          <button
            type="button"
            onClick={() => setShowRegister(true)}
            disabled={readOnly}
            className="btn-primary text-sm inline-flex items-center gap-1.5 disabled:opacity-40"
          >
            <Plus className="w-4 h-4" aria-hidden="true" />
            Register sensor
          </button>
        )}
      </div>

      {error && <p role="alert" className="text-sm text-red-400">{error}</p>}
      {loading && !sensors && <p className="text-sm text-gray-500">Loading…</p>}

      {mode === 'central' && sensors && (
        sensors.items.length === 0 ? (
          <p className="text-sm text-gray-500">No sensors registered yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-[#2a2a3a]">
                  {['Sensor', 'Last seen', 'Address', 'Version', 'Events', ''].map((h, i) => (
                    <th key={h || i} className="px-3 py-2 text-left text-xs font-medium text-gray-500 uppercase">
                      {h || <span className="sr-only">Actions</span>}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-[#2a2a3a]/50">
                {sensors.items.map((s) => (
                  <tr key={s.id} className={clsx(s.revoked && 'opacity-50')}>
                    <td className="px-3 py-2">
                      <span className="flex items-center gap-2">
                        <span
                          className={clsx('w-2 h-2 rounded-full', s.revoked ? 'bg-gray-600' : s.online ? 'bg-green-500' : 'bg-red-500')}
                          aria-hidden="true"
                        />
                        <span className="text-gray-200">{s.name}</span>
                        <span className="sr-only">{s.revoked ? 'revoked' : s.online ? 'online' : 'offline'}</span>
                        {s.revoked && <span className="text-xs text-gray-500">revoked</span>}
                      </span>
                      {s.hostname && <span className="block text-xs text-gray-500 font-mono">{s.hostname}</span>}
                    </td>
                    <td className="px-3 py-2 text-gray-400" title={formatDate(s.last_seen)}>
                      {s.last_seen ? formatRelativeTime(s.last_seen) : 'Never'}
                    </td>
                    <td className="px-3 py-2 font-mono text-gray-400">{s.last_ip ?? '-'}</td>
                    <td className="px-3 py-2 font-mono text-gray-400">{s.version ?? '-'}</td>
                    <td className="px-3 py-2 font-mono text-gray-400">{formatNumber(s.event_count)}</td>
                    <td className="px-3 py-2 text-right">
                      {!s.revoked && (
                        <button
                          type="button"
                          onClick={() => {
                            setRevokeError(null);
                            setRevoking(s);
                          }}
                          disabled={readOnly}
                          className="text-xs text-red-400 hover:text-red-300 disabled:opacity-40"
                          aria-label={`Revoke sensor ${s.name}`}
                        >
                          Revoke
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )
      )}

      {mode === 'sensor' && (
        sensors?.link ? (
          <dl className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-sm">
            {Object.entries(sensors.link).map(([k, v]) => (
              <div key={k} className="p-3 rounded-lg bg-[#0a0a0f] border border-[#2a2a3a] min-w-0">
                <dt className="text-xs text-gray-600 uppercase tracking-wider">{k.replaceAll('_', ' ')}</dt>
                <dd className="font-mono text-gray-300 mt-1 break-all">
                  {v === null || v === undefined ? '-' : typeof v === 'object' ? JSON.stringify(v) : String(v)}
                </dd>
              </div>
            ))}
          </dl>
        ) : (
          <p className="text-sm text-amber-400/80">
            The link to the central dashboard is not running. Check <code className="font-mono">CENTRAL_URL</code> and{' '}
            <code className="font-mono">SENSOR_KEY</code> in <code className="font-mono">.env</code>.
          </p>
        )
      )}

      {showRegister && (
        <RegisterSensorDialog
          onClose={() => setShowRegister(false)}
          onRegistered={() => void fetchSensors()}
        />
      )}

      {revoking && (
        <Modal title="Revoke sensor?" onClose={() => setRevoking(null)}>
          <p className="text-sm text-gray-400">
            <span className="text-gray-200">{revoking.name}</span> will no longer be able to send events.
            The events and incidents it already sent are kept.
          </p>
          {revokeError && <p role="alert" className="mt-3 text-sm text-red-400">{revokeError}</p>}
          <div className="flex gap-3 mt-5">
            <button type="button" onClick={doRevoke} disabled={revokeBusy} className="btn-primary text-sm bg-red-600 hover:bg-red-500 disabled:opacity-50">
              {revokeBusy ? 'Revoking...' : 'Revoke'}
            </button>
            <button type="button" onClick={() => setRevoking(null)} className="btn-secondary text-sm">
              Cancel
            </button>
          </div>
        </Modal>
      )}
    </div>
  );
}

function RegisterSensorDialog({ onClose, onRegistered }: { onClose: () => void; onRegistered: () => void }) {
  const [name, setName] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [apiKey, setApiKey] = useState<string | null>(null);
  const nameId = useId();
  const centralUrl = getBaseUrl();

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await registerSensor(name.trim());
      setApiKey(res.api_key);
      onRegistered();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to register sensor');
    } finally {
      setBusy(false);
    }
  };

  const envLines = apiKey ? `SENSOR_MODE=sensor\nCENTRAL_URL=${centralUrl}\nSENSOR_KEY=${apiKey}\n` : '';

  return (
    <Modal title={apiKey ? 'Sensor registered' : 'Register sensor'} onClose={onClose}>
      {apiKey ? (
        <div className="space-y-4">
          <p className="text-sm text-amber-300 bg-amber-500/10 border border-amber-500/20 rounded-lg px-3 py-2">
            The key is shown once. Put these lines in the sensor&apos;s <code className="font-mono">.env</code> and restart it.
          </p>
          <div>
            <div className="flex items-center justify-between mb-1">
              <span className="text-xs text-gray-500 uppercase tracking-wider">API key</span>
              <CopyButton text={apiKey} />
            </div>
            <code className="block text-sm font-mono text-gray-200 bg-[#0a0a0f] border border-[#2a2a3a] rounded-lg px-3 py-2 break-all select-all">
              {apiKey}
            </code>
          </div>
          <div>
            <div className="flex items-center justify-between mb-1">
              <span className="text-xs text-gray-500 uppercase tracking-wider">.env lines</span>
              <CopyButton text={envLines} />
            </div>
            <pre className="text-sm font-mono text-gray-200 bg-[#0a0a0f] border border-[#2a2a3a] rounded-lg px-3 py-2 whitespace-pre-wrap break-all select-all">
              {envLines}
            </pre>
            <p className="text-xs text-gray-600 mt-1">
              CENTRAL_URL must be reachable from the sensor. Change it if the sensor sees this host under another name.
            </p>
          </div>
          <button type="button" onClick={onClose} className="btn-primary text-sm">
            Done
          </button>
        </div>
      ) : (
        <form onSubmit={submit} className="space-y-4">
          <div>
            <label htmlFor={nameId} className="label-text">Name</label>
            <input
              id={nameId}
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              maxLength={128}
              className="input-field w-full"
              placeholder="branch-office-pi"
              autoFocus
            />
          </div>
          {error && <p role="alert" className="text-sm text-red-400">{error}</p>}
          <div className="flex gap-3">
            <button type="submit" disabled={busy || !name.trim()} className="btn-primary text-sm disabled:opacity-50">
              {busy ? 'Registering...' : 'Register'}
            </button>
            <button type="button" onClick={onClose} className="btn-secondary text-sm">
              Cancel
            </button>
          </div>
        </form>
      )}
    </Modal>
  );
}

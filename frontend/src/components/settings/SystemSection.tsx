'use client';

import React, { useCallback, useEffect, useState } from 'react';
import { Archive, Clock, Download, Drama, Server } from 'lucide-react';
import clsx from 'clsx';
import { useStore } from '@/stores/useStore';
import { createBackup, getBackupDownloadUrl, getBackups, getPersonas, getSystemInfo } from '@/lib/api';
import type { BackupsResponse, Persona, SystemInfo } from '@/lib/api';
import { formatBytes, formatDate, formatRelativeTime } from '@/utils/formatters';

export function formatUptime(seconds: number): string {
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

function Tile({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="p-3 rounded-lg bg-[#0a0a0f] border border-[#2a2a3a] min-w-0">
      <span className="text-xs text-gray-600 uppercase tracking-wider">{label}</span>
      <div className="text-sm font-mono text-gray-300 mt-1 truncate">{children}</div>
    </div>
  );
}

export default function SystemSection() {
  const readOnly = useStore((s) => s.readOnly);
  const [info, setInfo] = useState<SystemInfo | null>(null);
  const [personas, setPersonas] = useState<Persona[]>([]);
  const [backups, setBackups] = useState<BackupsResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [backupError, setBackupError] = useState<string | null>(null);
  const [backingUp, setBackingUp] = useState(false);

  const loadBackups = useCallback(async () => {
    try {
      setBackups(await getBackups());
      setBackupError(null);
    } catch (err) {
      setBackupError(err instanceof Error ? err.message : 'Failed to load backups');
    }
  }, []);

  useEffect(() => {
    let active = true;
    Promise.all([getSystemInfo(), getPersonas()])
      .then(([i, p]) => {
        if (!active) return;
        setInfo(i);
        setPersonas(p.personas || []);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : 'Failed to load system information');
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (readOnly) return;
    let active = true;
    getBackups()
      .then((b) => {
        if (active) setBackups(b);
      })
      .catch((err) => {
        if (active) setBackupError(err instanceof Error ? err.message : 'Failed to load backups');
      });
    return () => {
      active = false;
    };
  }, [readOnly]);

  const backupNow = async () => {
    setBackingUp(true);
    setBackupError(null);
    try {
      await createBackup();
      await loadBackups();
    } catch (err) {
      setBackupError(err instanceof Error ? err.message : 'Backup failed');
    } finally {
      setBackingUp(false);
    }
  };

  const current = info?.persona;
  const currentId = current?.id ?? personas.find((p) => p.label && p.label === current?.label)?.id;

  return (
    <div className="space-y-6">
      <div className="card p-5">
        <h3 className="text-sm font-semibold text-gray-200 mb-4 flex items-center gap-2">
          <Server className="w-4 h-4 text-amber-500" aria-hidden="true" />
          System Information
        </h3>
        {error && <p role="alert" className="text-sm text-red-400">{error}</p>}
        {info && (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <Tile label="Version">HoneyOS v{info.version}</Tile>
            <Tile label="Uptime">
              <span className="flex items-center gap-1.5" title={`Started ${formatDate(info.started_at)}`}>
                <Clock className="w-3.5 h-3.5 text-gray-600" aria-hidden="true" />
                {formatUptime(info.uptime_seconds)}
              </span>
            </Tile>
            <Tile label="Database size">{info.db_size_bytes == null ? 'N/A' : formatBytes(info.db_size_bytes)}</Tile>
            <Tile label="Persona">{current?.label ?? current?.id ?? 'Default'}</Tile>
          </div>
        )}
      </div>

      <div className="card p-5">
        <h3 className="text-sm font-semibold text-gray-200 mb-1 flex items-center gap-2">
          <Drama className="w-4 h-4 text-amber-500" aria-hidden="true" />
          Personas
        </h3>
        <p className="text-xs text-gray-500 mb-4">
          A persona sets the banners, hostnames and versions every honeypot shows, so the decoys
          look like one kind of machine. Set <code className="font-mono text-amber-500/80">PERSONA</code> in{' '}
          <code className="font-mono text-amber-500/80">.env</code> and restart to change it.
        </p>
        {personas.length === 0 ? (
          <p className="text-sm text-gray-600">No personas reported.</p>
        ) : (
          <ul className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {personas.map((p, i) => {
              const active = !!p.id && p.id === currentId;
              return (
                <li
                  key={p.id ?? i}
                  className={clsx(
                    'p-3 rounded-lg border',
                    active ? 'border-amber-500/30 bg-amber-500/5' : 'border-[#2a2a3a] bg-[#0a0a0f]'
                  )}
                >
                  <div className="flex items-center gap-2">
                    <span className="text-sm text-gray-200">{p.label ?? p.id}</span>
                    {p.id && <code className="text-xs font-mono text-gray-600">{p.id}</code>}
                    {active && <span className="ml-auto text-xs text-amber-400">In use</span>}
                  </div>
                  {p.description && <p className="text-xs text-gray-500 mt-1">{p.description}</p>}
                </li>
              );
            })}
          </ul>
        )}
      </div>

      <div className="card p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-gray-200 flex items-center gap-2">
              <Archive className="w-4 h-4 text-amber-500" aria-hidden="true" />
              Backups
            </h3>
            {backups && (
              <p className="text-xs text-gray-500 mt-1">
                {backups.interval_hours > 0
                  ? `Automatic every ${backups.interval_hours}h, keeping ${backups.keep}.`
                  : 'Automatic backups are off.'}{' '}
                Stored in <code className="font-mono">{backups.directory}</code>.
              </p>
            )}
          </div>
          <button
            type="button"
            onClick={backupNow}
            disabled={readOnly || backingUp}
            className="btn-primary text-sm disabled:opacity-40"
          >
            {backingUp ? 'Backing up...' : 'Back up now'}
          </button>
        </div>
        {readOnly ? (
          <p className="text-sm text-amber-400/80 bg-amber-500/5 border border-amber-500/20 rounded-lg px-3 py-2">
            Backups are unavailable in read-only mode.
          </p>
        ) : (
          <>
            {backupError && <p role="alert" className="text-sm text-red-400">{backupError}</p>}
            {backups && backups.backups.length === 0 && <p className="text-sm text-gray-600">No backups yet.</p>}
            {backups && backups.backups.length > 0 && (
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="border-b border-[#2a2a3a]">
                      {['File', 'Kind', 'Size', 'Created', ''].map((h, i) => (
                        <th key={h || i} className="px-3 py-2 text-left text-xs font-medium text-gray-500 uppercase">
                          {h || <span className="sr-only">Download</span>}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#2a2a3a]/50">
                    {backups.backups.map((b) => (
                      <tr key={b.name}>
                        <td className="px-3 py-2 font-mono text-gray-300 break-all">{b.name}</td>
                        <td className="px-3 py-2 text-gray-400">{b.kind}</td>
                        <td className="px-3 py-2 font-mono text-gray-400">{formatBytes(b.size_bytes)}</td>
                        <td className="px-3 py-2 text-gray-500" title={formatDate(b.created_at)}>
                          {formatRelativeTime(b.created_at)}
                        </td>
                        <td className="px-3 py-2 text-right">
                          <a
                            href={getBackupDownloadUrl(b.name)}
                            className="inline-flex items-center gap-1 text-xs text-amber-400 hover:text-amber-300"
                            aria-label={`Download backup ${b.name}`}
                          >
                            <Download className="w-3.5 h-3.5" aria-hidden="true" />
                            Download
                          </a>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}

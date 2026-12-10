'use client';

import React, { useEffect, useId, useState } from 'react';
import Link from 'next/link';
import { useShallow } from 'zustand/react/shallow';
import { Download, Footprints, Plus, Trash2 } from 'lucide-react';
import { useStore } from '@/stores/useStore';
import { createBreadcrumb, deleteBreadcrumb, getBreadcrumbTypes } from '@/lib/api';
import type { Breadcrumb, BreadcrumbType } from '@/lib/api';
import { breadcrumbFiles } from '@/lib/breadcrumbs';
import Modal from '@/components/ui/Modal';
import CopyButton from '@/components/ui/CopyButton';
import ProtocolBadge from '@/components/ui/ProtocolBadge';
import { downloadText } from '@/lib/download';
import { formatDate, formatNumber, formatRelativeTime } from '@/utils/formatters';

export default function BreadcrumbsPage() {
  const { breadcrumbs, defaultHost, loading, error, fetchBreadcrumbs, readOnly } = useStore(
    useShallow((s) => ({
      breadcrumbs: s.breadcrumbs,
      defaultHost: s.breadcrumbsDefaultHost,
      loading: s.breadcrumbsLoading,
      error: s.breadcrumbsError,
      fetchBreadcrumbs: s.fetchBreadcrumbs,
      readOnly: s.readOnly,
    }))
  );
  const [types, setTypes] = useState<BreadcrumbType[]>([]);
  const [typesError, setTypesError] = useState<string | null>(null);
  const [showCreate, setShowCreate] = useState(false);
  const [created, setCreated] = useState<Breadcrumb | null>(null);
  const [deleting, setDeleting] = useState<Breadcrumb | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  useEffect(() => {
    void fetchBreadcrumbs();
  }, [fetchBreadcrumbs]);

  useEffect(() => {
    let active = true;
    getBreadcrumbTypes()
      .then((res) => {
        if (active) setTypes(res.types || []);
      })
      .catch((err) => {
        if (active) setTypesError(err instanceof Error ? err.message : 'Failed to load breadcrumb types');
      });
    return () => {
      active = false;
    };
  }, []);

  const typeName = (t: string) => types.find((x) => x.type === t)?.name ?? t;

  const confirmDelete = async () => {
    if (!deleting) return;
    setDeleteBusy(true);
    setDeleteError(null);
    try {
      await deleteBreadcrumb(deleting.id);
      setDeleting(null);
      void fetchBreadcrumbs();
    } catch (err) {
      setDeleteError(err instanceof Error ? err.message : 'Failed to delete breadcrumb');
    } finally {
      setDeleteBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-gray-100 flex items-center gap-2">
            <Footprints className="w-6 h-6 text-amber-500" aria-hidden="true" />
            Breadcrumbs
          </h1>
          <p className="text-sm text-gray-500 mt-1 max-w-2xl">
            Fake credentials and connection files to plant on real machines. Each one
            points at a honeypot, so anyone who finds and uses it shows up here as a
            critical event.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setShowCreate(true)}
          disabled={readOnly || types.length === 0}
          className="btn-primary flex items-center gap-2 text-sm disabled:opacity-40 disabled:cursor-not-allowed"
        >
          <Plus className="w-4 h-4" aria-hidden="true" />
          New breadcrumb
        </button>
      </div>

      {readOnly && (
        <p className="text-sm text-amber-400/80 bg-amber-500/5 border border-amber-500/20 rounded-lg px-3 py-2">
          Read-only mode: breadcrumb contents and downloads are hidden.
        </p>
      )}
      {(error || typesError) && (
        <div role="alert" className="card p-4 border-red-500/30 bg-red-500/5 text-red-400 text-sm">
          {error || typesError}
        </div>
      )}

      <div className="card overflow-hidden">
        {loading && breadcrumbs.length === 0 ? (
          <div className="p-12 text-center">
            <div className="inline-block w-6 h-6 border-2 border-amber-500/30 border-t-amber-500 rounded-full animate-spin" />
            <p className="mt-3 text-sm text-gray-500">Loading breadcrumbs...</p>
          </div>
        ) : breadcrumbs.length === 0 ? (
          <div className="p-12 text-center text-sm text-gray-500">
            No breadcrumbs yet. Create one and leave it where an intruder would look.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead>
                <tr className="border-b border-[#2a2a3a]">
                  {['Type', 'Label', 'Points at', 'Username', 'Created', 'Triggers', 'Last trigger', ''].map((h, i) => (
                    <th key={h || i} className="px-4 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                      {h || <span className="sr-only">Actions</span>}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-[#2a2a3a]/50">
                {breadcrumbs.map((b) => (
                  <tr key={b.id} className="hover:bg-[#1c1c28] transition-colors">
                    <td className="px-4 py-3 text-sm text-gray-300 whitespace-nowrap">{typeName(b.type)}</td>
                    <td className="px-4 py-3 text-sm text-gray-200">{b.label}</td>
                    <td className="px-4 py-3 text-sm font-mono text-gray-400">{b.host}</td>
                    <td className="px-4 py-3 text-sm font-mono text-gray-400">{b.username || '-'}</td>
                    <td className="px-4 py-3 text-sm text-gray-500 whitespace-nowrap" title={formatDate(b.created_at)}>
                      {formatRelativeTime(b.created_at)}
                    </td>
                    <td className="px-4 py-3 text-sm">
                      <span className={b.trigger_count > 0 ? 'font-semibold text-red-400' : 'text-gray-500'}>
                        {formatNumber(b.trigger_count)}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-sm whitespace-nowrap">
                      {b.last_trigger ? (
                        <span className="flex items-center gap-2">
                          <ProtocolBadge protocol={b.last_trigger.protocol} />
                          <Link
                            href={`/events?event=${encodeURIComponent(b.last_trigger.event_id)}`}
                            className="font-mono text-amber-400 hover:text-amber-300"
                            title={formatDate(b.last_trigger.timestamp)}
                          >
                            {b.last_trigger.source_ip}
                          </Link>
                          <span className="text-gray-500">{formatRelativeTime(b.last_trigger.timestamp)}</span>
                        </span>
                      ) : (
                        <span className="text-gray-600">Never</span>
                      )}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <button
                        type="button"
                        onClick={() => {
                          setDeleteError(null);
                          setDeleting(b);
                        }}
                        disabled={readOnly}
                        aria-label={`Delete breadcrumb ${b.label}`}
                        className="p-1.5 rounded-md text-gray-500 hover:text-red-400 hover:bg-red-500/10 transition-colors disabled:opacity-40"
                      >
                        <Trash2 className="w-4 h-4" aria-hidden="true" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {showCreate && (
        <CreateBreadcrumbDialog
          types={types}
          defaultHost={defaultHost}
          onClose={() => setShowCreate(false)}
          onCreated={(crumb) => {
            setShowCreate(false);
            setCreated(crumb);
            void fetchBreadcrumbs();
          }}
        />
      )}

      {created && (
        <CreatedBreadcrumbDialog
          crumb={created}
          plant={types.find((t) => t.type === created.type)?.plant}
          readOnly={readOnly}
          onClose={() => setCreated(null)}
        />
      )}

      {deleting && (
        <Modal title="Delete breadcrumb?" onClose={() => setDeleting(null)}>
          <p className="text-sm text-gray-400">
            Delete <span className="text-gray-200">{deleting.label}</span>? Copies already planted
            stop being tracked: a later use will no longer be tied to this breadcrumb.
          </p>
          {deleteError && (
            <p role="alert" className="mt-3 text-sm text-red-400">
              {deleteError}
            </p>
          )}
          <div className="flex items-center gap-3 mt-5">
            <button
              type="button"
              onClick={confirmDelete}
              disabled={deleteBusy}
              className="btn-primary text-sm bg-red-600 hover:bg-red-500 disabled:opacity-50"
            >
              {deleteBusy ? 'Deleting...' : 'Delete'}
            </button>
            <button type="button" onClick={() => setDeleting(null)} className="btn-secondary text-sm">
              Cancel
            </button>
          </div>
        </Modal>
      )}
    </div>
  );
}

function CreateBreadcrumbDialog({
  types,
  defaultHost,
  onClose,
  onCreated,
}: {
  types: BreadcrumbType[];
  defaultHost: string;
  onClose: () => void;
  onCreated: (crumb: Breadcrumb) => void;
}) {
  const [type, setType] = useState(types[0]?.type ?? '');
  const [label, setLabel] = useState('');
  const [host, setHost] = useState(defaultHost);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const ids = { type: useId(), plant: useId(), label: useId(), host: useId(), hostHint: useId() };
  const selected = types.find((t) => t.type === type);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!label.trim()) {
      setError('Say where this will be planted, e.g. "finance-laptop Desktop"');
      return;
    }
    setSaving(true);
    setError(null);
    try {
      const crumb = await createBreadcrumb({ type, label: label.trim(), host: host.trim() || undefined });
      onCreated(crumb);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create breadcrumb');
      setSaving(false);
    }
  };

  return (
    <Modal title="New breadcrumb" onClose={onClose}>
      <form onSubmit={submit} className="space-y-4">
        <div>
          <label htmlFor={ids.type} className="label-text">Type</label>
          <select
            id={ids.type}
            value={type}
            onChange={(e) => setType(e.target.value)}
            className="select-field w-full"
            aria-describedby={ids.plant}
          >
            {types.map((t) => (
              <option key={t.type} value={t.type}>
                {t.name}
              </option>
            ))}
          </select>
          {selected?.plant && (
            <p id={ids.plant} className="text-xs text-gray-500 mt-1.5">
              Plant it: {selected.plant}
            </p>
          )}
        </div>
        <div>
          <label htmlFor={ids.label} className="label-text">Label</label>
          <input
            id={ids.label}
            type="text"
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            className="input-field w-full"
            placeholder="Where it will live, e.g. finance-laptop Desktop"
            maxLength={200}
            autoFocus
          />
        </div>
        <div>
          <label htmlFor={ids.host} className="label-text">Honeypot host</label>
          <input
            id={ids.host}
            type="text"
            value={host}
            onChange={(e) => setHost(e.target.value)}
            className="input-field w-full font-mono"
            placeholder={defaultHost || 'hostname or IP'}
            aria-describedby={ids.hostHint}
            spellCheck={false}
          />
          <p id={ids.hostHint} className="text-xs text-gray-500 mt-1.5">
            The address the breadcrumb points at. It must reach this HoneyOS from the machine you plant it on.
          </p>
        </div>
        {error && (
          <p role="alert" className="text-sm text-red-400 bg-red-500/10 border border-red-500/20 rounded-lg px-3 py-2">
            {error}
          </p>
        )}
        <div className="flex items-center gap-3 pt-1">
          <button type="submit" disabled={saving || !type} className="btn-primary text-sm disabled:opacity-50">
            {saving ? 'Creating...' : 'Create'}
          </button>
          <button type="button" onClick={onClose} className="btn-secondary text-sm">
            Cancel
          </button>
        </div>
      </form>
    </Modal>
  );
}

function CreatedBreadcrumbDialog({
  crumb,
  plant,
  readOnly,
  onClose,
}: {
  crumb: Breadcrumb;
  plant?: string;
  readOnly: boolean;
  onClose: () => void;
}) {
  const files = readOnly ? [] : breadcrumbFiles(crumb);
  return (
    <Modal title="Breadcrumb created" onClose={onClose} className="max-w-2xl">
      <div className="space-y-4">
        <p className="text-sm text-amber-300 bg-amber-500/10 border border-amber-500/20 rounded-lg px-3 py-2">
          Save this now. It is shown once; close this dialog and it is gone from the dashboard.
        </p>
        {plant && <p className="text-sm text-gray-400">Plant it: {plant}</p>}
        {files.length === 0 ? (
          <p className="text-sm text-gray-500">The content is not available in read-only mode.</p>
        ) : (
          files.map((f) => (
            <div key={f.filename} className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-sm font-mono text-gray-200">{f.filename}</span>
                <div className="flex items-center gap-2">
                  <CopyButton text={f.content} />
                  <button
                    type="button"
                    onClick={() => downloadText(f.filename.split(/[\\/]/).pop() || 'breadcrumb.txt', f.content)}
                    className="btn-secondary text-xs inline-flex items-center gap-1.5"
                  >
                    <Download className="w-3.5 h-3.5" aria-hidden="true" />
                    Download
                  </button>
                </div>
              </div>
              <pre
                className="text-xs font-mono text-gray-300 bg-[#0a0a0f] border border-[#2a2a3a] rounded-lg p-3 overflow-auto max-h-64 whitespace-pre-wrap break-all"
                data-testid="breadcrumb-content"
              >
                {f.content}
              </pre>
            </div>
          ))
        )}
        <button type="button" onClick={onClose} className="btn-primary text-sm">
          I have saved it
        </button>
      </div>
    </Modal>
  );
}

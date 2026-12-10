'use client';

import React, { useEffect, useId, useState } from 'react';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { ArrowLeft, ChevronDown, ChevronRight, ShieldAlert } from 'lucide-react';
import { getIncident, updateIncident } from '@/lib/api';
import type { IncidentDetail } from '@/lib/api';
import { useStore } from '@/stores/useStore';
import SeverityBadge from '@/components/ui/SeverityBadge';
import ProtocolBadge from '@/components/ui/ProtocolBadge';
import InternalBadge from '@/components/ui/InternalBadge';
import IncidentStatusBadge from '@/components/ui/IncidentStatusBadge';
import EventDetailView from '@/components/shared/EventDetailView';
import { INCIDENT_STATUSES, formatEventType } from '@/lib/constants';
import { summarizeEvent } from '@/lib/eventSummary';
import {
  formatDate,
  formatDuration,
  formatNumber,
  formatRelativeTime,
  revealControlChars,
} from '@/utils/formatters';

export default function IncidentDetailPage() {
  const params = useParams<{ id: string }>();
  const id = params?.id ? decodeURIComponent(String(params.id)) : '';
  const readOnly = useStore((s) => s.readOnly);
  const fetchOpenIncidentCount = useStore((s) => s.fetchOpenIncidentCount);

  const [data, setData] = useState<IncidentDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState('');
  const [notes, setNotes] = useState('');
  const [saving, setSaving] = useState(false);
  const [saveResult, setSaveResult] = useState<{ ok: boolean; message: string } | null>(null);
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const ids = { status: useId(), notes: useId() };

  useEffect(() => {
    if (!id) return;
    let active = true;
    getIncident(id)
      .then((res) => {
        if (!active) return;
        setData(res);
        setStatus(res.incident.status);
        setNotes(res.incident.notes ?? '');
        setError(null);
        setLoading(false);
      })
      .catch((err) => {
        if (!active) return;
        setError(err instanceof Error ? err.message : 'Failed to load incident');
        setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [id]);

  const incident = data?.incident;
  const dirty = !!incident && (status !== incident.status || notes !== (incident.notes ?? ''));

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!incident) return;
    setSaving(true);
    setSaveResult(null);
    try {
      const patch: { status?: string; notes?: string } = {};
      if (status !== incident.status) patch.status = status;
      if (notes !== (incident.notes ?? '')) patch.notes = notes;
      const updated = await updateIncident(incident.id, patch);
      setData((prev) => (prev ? { ...prev, incident: updated } : prev));
      setStatus(updated.status);
      setNotes(updated.notes ?? '');
      setSaveResult({ ok: true, message: 'Saved' });
      void fetchOpenIncidentCount();
    } catch (err) {
      setSaveResult({ ok: false, message: err instanceof Error ? err.message : 'Failed to save' });
    } finally {
      setSaving(false);
    }
  };

  const toggleEvent = (eventId: string) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(eventId)) next.delete(eventId);
      else next.add(eventId);
      return next;
    });
  };

  return (
    <div className="space-y-6">
      <Link href="/incidents" className="inline-flex items-center gap-1.5 text-sm text-gray-500 hover:text-amber-400 transition-colors">
        <ArrowLeft className="w-4 h-4" aria-hidden="true" />
        All incidents
      </Link>

      {error && (
        <div role="alert" className="card p-4 border-red-500/30 bg-red-500/5 text-red-400 text-sm">
          {error}
        </div>
      )}

      {loading && !data ? (
        <div className="card p-12 text-center">
          <div className="inline-block w-6 h-6 border-2 border-amber-500/30 border-t-amber-500 rounded-full animate-spin" />
          <p className="mt-3 text-sm text-gray-500">Loading incident...</p>
        </div>
      ) : incident && data ? (
        <>
          {/* Summary */}
          <div className="card p-5 space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div>
                <h1 className="text-2xl font-bold text-gray-100 flex items-center gap-2">
                  <ShieldAlert className="w-6 h-6 text-amber-500" aria-hidden="true" />
                  Incident from{' '}
                  <Link
                    href={`/attackers/${encodeURIComponent(incident.source_ip)}`}
                    className="font-mono text-amber-400 hover:text-amber-300"
                  >
                    {incident.source_ip}
                  </Link>
                </h1>
                <p className="text-sm text-gray-400 mt-2">
                  {revealControlChars(incident.summary, { multiline: false }) || 'No summary'}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={incident.severity} />
                <IncidentStatusBadge status={incident.status} />
                {incident.is_internal && <InternalBadge />}
              </div>
            </div>
            <dl className="grid grid-cols-2 sm:grid-cols-4 gap-4">
              <Stat label="First seen" value={formatDate(incident.first_seen)} />
              <Stat label="Last seen" value={formatRelativeTime(incident.last_seen)} />
              <Stat label="Events" value={formatNumber(incident.event_count)} />
              <Stat label="Sensor" value={incident.sensor_id ?? 'This host'} />
              {incident.acknowledged_at && (
                <Stat
                  label="Acknowledged"
                  value={`${formatRelativeTime(incident.acknowledged_at)}${incident.acknowledged_by ? ` by ${incident.acknowledged_by}` : ''}`}
                />
              )}
            </dl>
            <div className="flex flex-wrap gap-1.5">
              {(incident.protocols || []).map((p) => (
                <ProtocolBadge key={p} protocol={p} />
              ))}
            </div>
            <Link
              href={`/events?incident_id=${encodeURIComponent(incident.id)}`}
              className="inline-block text-sm text-amber-400 hover:text-amber-300"
            >
              Open these events in the Events page
            </Link>
          </div>

          {/* Triage */}
          <form onSubmit={save} className="card p-5 space-y-4">
            <h2 className="text-sm font-semibold text-gray-200">Triage</h2>
            <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
              <div>
                <label htmlFor={ids.status} className="label-text">Status</label>
                <select
                  id={ids.status}
                  value={status}
                  onChange={(e) => setStatus(e.target.value)}
                  disabled={readOnly}
                  className="select-field w-full"
                >
                  {INCIDENT_STATUSES.map((s) => (
                    <option key={s} value={s}>
                      {s.charAt(0).toUpperCase() + s.slice(1)}
                    </option>
                  ))}
                </select>
              </div>
              <div className="md:col-span-3">
                <label htmlFor={ids.notes} className="label-text">Notes</label>
                <textarea
                  id={ids.notes}
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  disabled={readOnly}
                  rows={3}
                  maxLength={10000}
                  className="input-field w-full text-sm"
                  placeholder="What you found, who you told, what you changed"
                />
              </div>
            </div>
            <div className="flex items-center gap-3">
              <button
                type="submit"
                disabled={readOnly || saving || !dirty}
                className="btn-primary text-sm disabled:opacity-50"
              >
                {saving ? 'Saving...' : 'Save'}
              </button>
              {saveResult && (
                <span role={saveResult.ok ? 'status' : 'alert'} className={saveResult.ok ? 'text-sm text-green-400' : 'text-sm text-red-400'}>
                  {saveResult.message}
                </span>
              )}
            </div>
          </form>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Sessions */}
            <div className="card">
              <div className="px-5 py-4 border-b border-[#2a2a3a]">
                <h2 className="text-sm font-semibold text-gray-200">Sessions ({data.sessions.length})</h2>
              </div>
              {data.sessions.length === 0 ? (
                <p className="px-5 py-6 text-sm text-gray-600">No interactive sessions</p>
              ) : (
                <ul className="divide-y divide-[#2a2a3a]/50">
                  {data.sessions.map((s) => (
                    <li key={s.id}>
                      <Link
                        href={`/sessions/${encodeURIComponent(s.id)}`}
                        className="flex items-center justify-between gap-3 px-5 py-3 hover:bg-[#1c1c28] transition-colors"
                      >
                        <span className="flex items-center gap-2">
                          <ProtocolBadge protocol={s.protocol} />
                          <span className="text-sm text-gray-300">{formatDate(s.start_time, 'MMM d, HH:mm:ss')}</span>
                        </span>
                        <span className="text-xs text-gray-500">
                          {formatNumber(s.commands_count)} commands · {formatDuration(s.duration_seconds)}
                        </span>
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            {/* Credentials */}
            <div className="card">
              <div className="px-5 py-4 border-b border-[#2a2a3a]">
                <h2 className="text-sm font-semibold text-gray-200">Credentials tried ({data.credentials.length})</h2>
              </div>
              {data.credentials.length === 0 ? (
                <p className="px-5 py-6 text-sm text-gray-600">None</p>
              ) : (
                <div className="overflow-x-auto max-h-80">
                  <table className="w-full">
                    <thead>
                      <tr className="border-b border-[#2a2a3a]">
                        {['Protocol', 'Username', 'Password', 'Tries'].map((h) => (
                          <th key={h} className="px-5 py-2 text-left text-xs font-medium text-gray-500 uppercase">
                            {h}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#2a2a3a]/50">
                      {data.credentials.map((c, i) => (
                        <tr key={`${c.protocol}-${c.username}-${c.password}-${i}`}>
                          <td className="px-5 py-2"><ProtocolBadge protocol={c.protocol} /></td>
                          <td className="px-5 py-2 text-sm font-mono text-gray-300 break-all">
                            {revealControlChars(c.username, { multiline: false })}
                          </td>
                          <td className="px-5 py-2 text-sm font-mono text-gray-300 break-all">
                            {revealControlChars(c.password, { multiline: false })}
                          </td>
                          <td className="px-5 py-2 text-sm text-gray-400">{formatNumber(c.count)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>

          {/* Timeline */}
          <div className="card">
            <div className="px-5 py-4 border-b border-[#2a2a3a]">
              <h2 className="text-sm font-semibold text-gray-200">Timeline</h2>
              {data.events_truncated && (
                <p className="text-xs text-gray-500 mt-1">
                  Showing the first {formatNumber(data.events.length)} of {formatNumber(data.events_total)} events.
                </p>
              )}
            </div>
            {data.events.length === 0 ? (
              <p className="px-5 py-6 text-sm text-gray-600">No events</p>
            ) : (
              <ol className="divide-y divide-[#2a2a3a]/50">
                {data.events.map((ev) => {
                  const open = expanded.has(ev.id);
                  const Icon = open ? ChevronDown : ChevronRight;
                  return (
                    <li key={ev.id}>
                      <button
                        type="button"
                        onClick={() => toggleEvent(ev.id)}
                        aria-expanded={open}
                        className="w-full flex items-center gap-3 px-5 py-2.5 text-left hover:bg-[#1c1c28] transition-colors"
                      >
                        <Icon className="w-4 h-4 text-gray-500 shrink-0" aria-hidden="true" />
                        <span className="text-xs text-gray-500 font-mono whitespace-nowrap">
                          {formatDate(ev.timestamp, 'MMM d, HH:mm:ss')}
                        </span>
                        <ProtocolBadge protocol={ev.protocol} />
                        <span className="text-sm text-gray-300 whitespace-nowrap">{formatEventType(ev.event_type)}</span>
                        <span className="text-sm text-gray-500 truncate flex-1 min-w-0">{summarizeEvent(ev, 100)}</span>
                        <SeverityBadge severity={ev.severity} />
                      </button>
                      {open && (
                        <div className="px-12 pb-4 space-y-3">
                          <EventDetailView event={ev} />
                          <div className="flex gap-4 text-sm">
                            <Link href={`/events?event=${encodeURIComponent(ev.id)}`} className="text-amber-400 hover:text-amber-300">
                              Open event
                            </Link>
                            {ev.session_id && (
                              <Link href={`/sessions/${encodeURIComponent(ev.session_id)}`} className="text-amber-400 hover:text-amber-300">
                                Open session
                              </Link>
                            )}
                          </div>
                        </div>
                      )}
                    </li>
                  );
                })}
              </ol>
            )}
          </div>
        </>
      ) : null}
    </div>
  );
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div className="p-3 rounded-lg bg-[#0a0a0f] border border-[#2a2a3a] min-w-0">
      <dt className="text-xs text-gray-600 uppercase tracking-wider">{label}</dt>
      <dd className="text-sm text-gray-300 mt-1 truncate" title={value}>{value}</dd>
    </div>
  );
}

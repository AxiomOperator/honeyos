'use client';

import React, { useCallback, useEffect, useId, useState } from 'react';
import Link from 'next/link';
import { useShallow } from 'zustand/react/shallow';
import { CheckCheck, ChevronLeft, ChevronRight, ShieldAlert, X } from 'lucide-react';
import { useStore } from '@/stores/useStore';
import { acknowledgeIncidents } from '@/lib/api';
import SeverityBadge from '@/components/ui/SeverityBadge';
import ProtocolBadge from '@/components/ui/ProtocolBadge';
import InternalBadge from '@/components/ui/InternalBadge';
import IncidentStatusBadge from '@/components/ui/IncidentStatusBadge';
import { INCIDENT_STATUSES, SEVERITIES } from '@/lib/constants';
import { formatNumber, formatRelativeTime, formatDate, revealControlChars } from '@/utils/formatters';
import { useDebouncedUrlParam, useUrlFilters } from '@/utils/useUrlFilters';
import clsx from 'clsx';

const PER_PAGE = 25;

export default function IncidentsPage() {
  const {
    incidents,
    incidentsTotal,
    incidentsPage,
    incidentsPages,
    incidentsLoading,
    incidentsError,
    fetchIncidents,
    fetchOpenIncidentCount,
    sensors,
    fetchSensors,
    readOnly,
  } = useStore(
    useShallow((s) => ({
      incidents: s.incidents,
      incidentsTotal: s.incidentsTotal,
      incidentsPage: s.incidentsPage,
      incidentsPages: s.incidentsPages,
      incidentsLoading: s.incidentsLoading,
      incidentsError: s.incidentsError,
      fetchIncidents: s.fetchIncidents,
      fetchOpenIncidentCount: s.fetchOpenIncidentCount,
      sensors: s.sensors,
      fetchSensors: s.fetchSensors,
      readOnly: s.readOnly,
    }))
  );

  const { getParam, setParam, clearParams } = useUrlFilters();
  const status = getParam('status');
  const severity = getParam('severity');
  const ip = getParam('ip');
  const sensorId = getParam('sensor_id');
  const internal = getParam('is_internal');
  const [ipInput, setIpInput] = useDebouncedUrlParam('ip');

  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [acking, setAcking] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionMessage, setActionMessage] = useState<string | null>(null);
  const ids = {
    status: useId(),
    severity: useId(),
    ip: useId(),
    sensor: useId(),
    internal: useId(),
  };

  useEffect(() => {
    void fetchSensors();
  }, [fetchSensors]);
  const sensorItems = sensors?.items ?? [];
  const sensorNames = new Map(sensorItems.map((s) => [s.id, s.name]));

  // A new page of results clears the selection (adjusted during render).
  const [selectionFor, setSelectionFor] = useState(incidents);
  if (selectionFor !== incidents) {
    setSelectionFor(incidents);
    setSelected(new Set());
  }

  const load = useCallback(
    (page = 1) => {
      void fetchIncidents({
        page,
        per_page: PER_PAGE,
        status: status || undefined,
        severity: severity || undefined,
        ip: ip || undefined,
        sensor_id: sensorId || undefined,
        is_internal: internal || undefined,
      });
    },
    [fetchIncidents, status, severity, ip, sensorId, internal]
  );

  useEffect(() => {
    load(1);
  }, [load]);

  const hasFilters = status || severity || ip || sensorId || internal;
  const allOnPageSelected = incidents.length > 0 && incidents.every((i) => selected.has(i.id));

  const toggle = (id: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleAll = () => {
    setSelected(allOnPageSelected ? new Set() : new Set(incidents.map((i) => i.id)));
  };

  const acknowledge = async (target: { ids: string[] } | { all_open: true }) => {
    setAcking(true);
    setActionError(null);
    setActionMessage(null);
    try {
      const res = await acknowledgeIncidents(target);
      setActionMessage(`Acknowledged ${formatNumber(res.updated)} incident${res.updated === 1 ? '' : 's'}`);
      load(incidentsPage);
      void fetchOpenIncidentCount();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to acknowledge incidents');
    } finally {
      setAcking(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-gray-100 flex items-center gap-2">
            <ShieldAlert className="w-6 h-6 text-amber-500" aria-hidden="true" />
            Incidents
          </h1>
          <p className="text-sm text-gray-500 mt-1">
            Activity from one source, grouped. {formatNumber(incidentsTotal)} matching.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => acknowledge({ ids: Array.from(selected) })}
            disabled={readOnly || acking || selected.size === 0}
            className="btn-secondary flex items-center gap-2 text-sm disabled:opacity-40 disabled:cursor-not-allowed"
          >
            <CheckCheck className="w-4 h-4" aria-hidden="true" />
            Acknowledge selected{selected.size > 0 ? ` (${selected.size})` : ''}
          </button>
          <button
            type="button"
            onClick={() => {
              if (window.confirm('Acknowledge every open incident?')) {
                void acknowledge({ all_open: true });
              }
            }}
            disabled={readOnly || acking}
            className="btn-secondary text-sm disabled:opacity-40 disabled:cursor-not-allowed"
          >
            Acknowledge all open
          </button>
        </div>
      </div>

      {/* Filters */}
      <div className="card p-4">
        <div className="flex items-center justify-between mb-3">
          <span className="text-sm font-medium text-gray-300">Filters</span>
          {hasFilters && (
            <button
              type="button"
              onClick={() => clearParams()}
              className="text-xs text-gray-500 hover:text-amber-400 flex items-center gap-1 transition-colors"
            >
              <X className="w-3 h-3" aria-hidden="true" />
              Clear all
            </button>
          )}
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
          <div>
            <label htmlFor={ids.status} className="label-text">Status</label>
            <select
              id={ids.status}
              value={status}
              onChange={(e) => setParam('status', e.target.value)}
              className="select-field w-full"
            >
              <option value="">All statuses</option>
              <option value="open,acknowledged">Open or acknowledged</option>
              {INCIDENT_STATUSES.map((s) => (
                <option key={s} value={s}>
                  {s.charAt(0).toUpperCase() + s.slice(1)}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor={ids.severity} className="label-text">Severity</label>
            <select
              id={ids.severity}
              value={severity}
              onChange={(e) => setParam('severity', e.target.value)}
              className="select-field w-full"
            >
              <option value="">All severities</option>
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>
                  {s.charAt(0).toUpperCase() + s.slice(1)}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor={ids.ip} className="label-text">Source IP</label>
            <input
              id={ids.ip}
              type="text"
              value={ipInput}
              onChange={(e) => setIpInput(e.target.value.trim())}
              className="input-field w-full font-mono"
              placeholder="e.g. 192.168.1.50"
              spellCheck={false}
            />
          </div>
          <div>
            <label htmlFor={ids.sensor} className="label-text">Sensor</label>
            <select
              id={ids.sensor}
              value={sensorId}
              onChange={(e) => setParam('sensor_id', e.target.value)}
              className="select-field w-full"
            >
              <option value="">All sensors</option>
              <option value="local">This host</option>
              {sensorItems.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name}
                </option>
              ))}
              {sensorId && sensorId !== 'local' && !sensorNames.has(sensorId) && (
                <option value={sensorId}>{sensorId}</option>
              )}
            </select>
          </div>
          <div>
            <label htmlFor={ids.internal} className="label-text">Source</label>
            <select
              id={ids.internal}
              value={internal}
              onChange={(e) => setParam('is_internal', e.target.value)}
              className="select-field w-full"
            >
              <option value="">Internal and external</option>
              <option value="true">Internal (LAN) only</option>
              <option value="false">External only</option>
            </select>
          </div>
        </div>
      </div>

      {(incidentsError || actionError) && (
        <div role="alert" className="card p-4 border-red-500/30 bg-red-500/5 text-red-400 text-sm">
          {incidentsError || actionError}
        </div>
      )}
      {actionMessage && (
        <div role="status" className="card p-3 border-green-500/30 bg-green-500/5 text-green-400 text-sm">
          {actionMessage}
        </div>
      )}

      <div className="card overflow-hidden">
        {incidentsLoading && incidents.length === 0 ? (
          <div className="p-12 text-center">
            <div className="inline-block w-6 h-6 border-2 border-amber-500/30 border-t-amber-500 rounded-full animate-spin" />
            <p className="mt-3 text-sm text-gray-500">Loading incidents...</p>
          </div>
        ) : incidents.length === 0 ? (
          <div className="p-12 text-center text-sm text-gray-500">
            {hasFilters ? 'No incidents match your filters' : 'No incidents yet. That is good news.'}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead>
                <tr className="border-b border-[#2a2a3a]">
                  <th className="px-4 py-3 w-10">
                    <input
                      type="checkbox"
                      checked={allOnPageSelected}
                      onChange={toggleAll}
                      disabled={readOnly}
                      aria-label="Select all incidents on this page"
                      className="accent-amber-500"
                    />
                  </th>
                  {['Source', 'Severity', 'Status', 'Summary', 'Protocols', 'Events', 'Last seen'].map((h) => (
                    <th key={h} className="px-4 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                      {h}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-[#2a2a3a]/50">
                {incidents.map((incident) => (
                  <tr
                    key={incident.id}
                    className={clsx('hover:bg-[#1c1c28] transition-colors', selected.has(incident.id) && 'bg-amber-500/5')}
                  >
                    <td className="px-4 py-3">
                      <input
                        type="checkbox"
                        checked={selected.has(incident.id)}
                        onChange={() => toggle(incident.id)}
                        disabled={readOnly}
                        aria-label={`Select incident from ${incident.source_ip}`}
                        className="accent-amber-500"
                      />
                    </td>
                    <td className="px-4 py-3 text-sm whitespace-nowrap">
                      <Link
                        href={`/incidents/${encodeURIComponent(incident.id)}`}
                        className="font-mono text-amber-400 hover:text-amber-300"
                      >
                        {incident.source_ip}
                      </Link>
                      {incident.is_internal && <InternalBadge className="ml-2" />}
                      {incident.sensor_id && (
                        <span className="block text-xs text-gray-500">
                          via {sensorNames.get(incident.sensor_id) ?? incident.sensor_id}
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-3">
                      <SeverityBadge severity={incident.severity} />
                    </td>
                    <td className="px-4 py-3">
                      <IncidentStatusBadge status={incident.status} />
                    </td>
                    <td className="px-4 py-3 text-sm text-gray-300 max-w-sm truncate">
                      {revealControlChars(incident.summary, { multiline: false }) || '-'}
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex flex-wrap gap-1">
                        {(incident.protocols || []).map((p) => (
                          <ProtocolBadge key={p} protocol={p} />
                        ))}
                      </div>
                    </td>
                    <td className="px-4 py-3 text-sm font-mono text-gray-400">{formatNumber(incident.event_count)}</td>
                    <td className="px-4 py-3 text-sm text-gray-500 whitespace-nowrap" title={formatDate(incident.last_seen)}>
                      {formatRelativeTime(incident.last_seen)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {incidentsPages > 1 && (
        <div className="flex items-center justify-between">
          <p className="text-sm text-gray-500">
            Page {incidentsPage} of {incidentsPages} ({formatNumber(incidentsTotal)} total)
          </p>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => load(incidentsPage - 1)}
              disabled={incidentsPage <= 1}
              className="btn-secondary flex items-center gap-1 text-sm disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <ChevronLeft className="w-4 h-4" aria-hidden="true" />
              Previous
            </button>
            <button
              type="button"
              onClick={() => load(incidentsPage + 1)}
              disabled={incidentsPage >= incidentsPages}
              className="btn-secondary flex items-center gap-1 text-sm disabled:opacity-40 disabled:cursor-not-allowed"
            >
              Next
              <ChevronRight className="w-4 h-4" aria-hidden="true" />
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

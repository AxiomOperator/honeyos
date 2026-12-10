'use client';

import React, { useEffect, useId, useState, useCallback, useRef } from 'react';
import Link from 'next/link';
import { useShallow } from 'zustand/react/shallow';
import {
  Filter,
  Download,
  ChevronLeft,
  ChevronRight,
  X,
} from 'lucide-react';
import { useStore } from '@/stores/useStore';
import SeverityBadge from '@/components/ui/SeverityBadge';
import ProtocolBadge from '@/components/ui/ProtocolBadge';
import InternalBadge from '@/components/ui/InternalBadge';
import EventDetailView from '@/components/shared/EventDetailView';
import { summarizeEvent } from '@/lib/eventSummary';
import { formatDate, formatRelativeTime, revealControlChars } from '@/utils/formatters';
import { useDebouncedUrlParam, useUrlFilters } from '@/utils/useUrlFilters';
import { getEvent, getEventsExportUrl } from '@/lib/api';
import type { Event } from '@/lib/api';
import { EVENT_PROTOCOLS, EVENT_TYPES, SEVERITIES, formatEventType } from '@/lib/constants';
import clsx from 'clsx';

const FOCUSABLE =
  'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

export default function EventsPage() {
  const {
    events,
    eventsTotal,
    eventsPage,
    eventsPages,
    eventsLoading,
    eventsError,
    fetchEvents,
    sensors,
    fetchSensors,
  } = useStore(
    useShallow((s) => ({
      sensors: s.sensors,
      fetchSensors: s.fetchSensors,
      events: s.events,
      eventsTotal: s.eventsTotal,
      eventsPage: s.eventsPage,
      eventsPages: s.eventsPages,
      eventsLoading: s.eventsLoading,
      eventsError: s.eventsError,
      fetchEvents: s.fetchEvents,
    }))
  );

  const { searchParams, getParam, setParam, clearParams } = useUrlFilters();
  const linkedEventId = searchParams.get('event');
  const [selectedEvent, setSelectedEvent] = useState<Event | null>(null);
  const [panelOpen, setPanelOpen] = useState(false);
  const [linkedEventError, setLinkedEventError] = useState<string | null>(null);
  const [showFilters, setShowFilters] = useState(true);
  const panelRef = useRef<HTMLDivElement>(null);
  const closeButtonRef = useRef<HTMLButtonElement>(null);
  // Element that had focus before the panel opened, to restore on close.
  const returnFocusRef = useRef<HTMLElement | null>(null);
  const panelTitleId = useId();
  const ids = {
    eventType: useId(),
    protocol: useId(),
    severity: useId(),
    startDate: useId(),
    endDate: useId(),
    sensor: useId(),
    internal: useId(),
    incident: useId(),
  };

  const filterEventType = getParam('event_type');
  const filterProtocol = getParam('protocol');
  const filterSeverity = getParam('severity');
  const filterStartDate = getParam('start_date');
  const filterEndDate = getParam('end_date');
  const filterSensor = getParam('sensor_id');
  const filterInternal = getParam('is_internal');
  const filterIncident = getParam('incident_id');
  const [incidentInput, setIncidentInput] = useDebouncedUrlParam('incident_id');

  useEffect(() => {
    void fetchSensors();
  }, [fetchSensors]);
  const sensorItems = sensors?.items ?? [];
  const sensorNames = new Map(sensorItems.map((s) => [s.id, s.name]));

  const loadEvents = useCallback(
    (page: number = 1) => {
      fetchEvents({
        page,
        per_page: 25,
        event_type: filterEventType || undefined,
        protocol: filterProtocol || undefined,
        severity: filterSeverity || undefined,
        start_date: filterStartDate || undefined,
        end_date: filterEndDate || undefined,
        sensor_id: filterSensor || undefined,
        is_internal: filterInternal || undefined,
        incident_id: filterIncident || undefined,
      });
    },
    [fetchEvents, filterEventType, filterProtocol, filterSeverity, filterStartDate, filterEndDate,
      filterSensor, filterInternal, filterIncident]
  );

  useEffect(() => {
    loadEvents(1);
  }, [loadEvents]);

  // Fetch and open the linked event from ?event=id
  useEffect(() => {
    if (!linkedEventId) return;
    let cancelled = false;
    getEvent(linkedEventId)
      .then((e) => {
        if (cancelled) return;
        returnFocusRef.current = document.activeElement as HTMLElement | null;
        setLinkedEventError(null);
        setSelectedEvent(e);
        setPanelOpen(true);
      })
      .catch((err) => {
        if (!cancelled) {
          setLinkedEventError(err instanceof Error ? err.message : 'Failed to load event');
        }
      });
    return () => {
      cancelled = true;
    };
  }, [linkedEventId]);

  const openPanel = (event: Event) => {
    returnFocusRef.current = document.activeElement as HTMLElement | null;
    setSelectedEvent(event);
    setPanelOpen(true);
  };

  const closePanel = useCallback(() => {
    setPanelOpen(false);
    // Clear the ?event= param if present
    if (linkedEventId) {
      setParam('event', '');
    }
    returnFocusRef.current?.focus();
    returnFocusRef.current = null;
  }, [linkedEventId, setParam]);

  // While the panel is open: move focus into it, close on Escape, and keep
  // Tab cycling inside it (it is a modal dialog).
  useEffect(() => {
    if (!panelOpen) return;
    closeButtonRef.current?.focus();
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        closePanel();
        return;
      }
      if (e.key !== 'Tab' || !panelRef.current) return;
      const focusable = Array.from(panelRef.current.querySelectorAll<HTMLElement>(FOCUSABLE));
      if (focusable.length === 0) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    };
    document.addEventListener('keydown', handleKey);
    return () => document.removeEventListener('keydown', handleKey);
  }, [panelOpen, closePanel]);

  const handleFilterChange = (key: string, value: string) => {
    setParam(key, value);
  };

  const clearFilters = () => {
    clearParams('event');
  };

  const hasActiveFilters =
    filterEventType || filterProtocol || filterSeverity || filterStartDate || filterEndDate ||
    filterSensor || filterInternal || filterIncident;

  // Server-side export: covers every matching event, not just this page.
  const handleExport = () => {
    const url = getEventsExportUrl({
      event_type: filterEventType,
      protocol: filterProtocol,
      severity: filterSeverity,
      start_date: filterStartDate,
      end_date: filterEndDate,
      sensor_id: filterSensor,
      is_internal: filterInternal,
      incident_id: filterIncident,
    });
    window.open(url, '_blank', 'noopener');
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-gray-100">Events</h1>
          <p className="text-sm text-gray-500 mt-1">
            {eventsTotal} total events recorded
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => setShowFilters(!showFilters)}
            className={clsx(
              'btn-secondary flex items-center gap-2 text-sm',
              showFilters && 'border-amber-500/30 text-amber-400'
            )}
          >
            <Filter className="w-4 h-4" />
            Filters
          </button>
          <button
            onClick={handleExport}
            className="btn-secondary flex items-center gap-2 text-sm"
          >
            <Download className="w-4 h-4" />
            Export
          </button>
        </div>
      </div>

      {/* Filters */}
      {showFilters && (
        <div className="card p-4">
          <div className="flex items-center justify-between mb-3">
            <span className="text-sm font-medium text-gray-300">Filters</span>
            {hasActiveFilters && (
              <button
                onClick={clearFilters}
                className="text-xs text-gray-500 hover:text-amber-400 flex items-center gap-1 transition-colors"
              >
                <X className="w-3 h-3" />
                Clear all
              </button>
            )}
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            <div>
              <label htmlFor={ids.eventType} className="label-text">Event Type</label>
              <select
                id={ids.eventType}
                value={filterEventType}
                onChange={(e) => handleFilterChange('event_type', e.target.value)}
                className="select-field w-full"
              >
                <option value="">All types</option>
                {EVENT_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {formatEventType(t)}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor={ids.protocol} className="label-text">Protocol</label>
              <select
                id={ids.protocol}
                value={filterProtocol}
                onChange={(e) => handleFilterChange('protocol', e.target.value)}
                className="select-field w-full"
              >
                <option value="">All protocols</option>
                {EVENT_PROTOCOLS.map((p) => (
                  <option key={p} value={p}>
                    {p.toUpperCase()}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor={ids.severity} className="label-text">Severity</label>
              <select
                id={ids.severity}
                value={filterSeverity}
                onChange={(e) => handleFilterChange('severity', e.target.value)}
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
              <label htmlFor={ids.startDate} className="label-text">Start Date</label>
              <input
                id={ids.startDate}
                type="date"
                value={filterStartDate}
                onChange={(e) => handleFilterChange('start_date', e.target.value)}
                className="input-field w-full"
              />
            </div>
            <div>
              <label htmlFor={ids.endDate} className="label-text">End Date</label>
              <input
                id={ids.endDate}
                type="date"
                value={filterEndDate}
                onChange={(e) => handleFilterChange('end_date', e.target.value)}
                className="input-field w-full"
              />
            </div>
            <div>
              <label htmlFor={ids.internal} className="label-text">Source</label>
              <select
                id={ids.internal}
                value={filterInternal}
                onChange={(e) => handleFilterChange('is_internal', e.target.value)}
                className="select-field w-full"
              >
                <option value="">Internal and external</option>
                <option value="true">Internal (LAN) only</option>
                <option value="false">External only</option>
              </select>
            </div>
            <div>
              <label htmlFor={ids.sensor} className="label-text">Sensor</label>
              <select
                id={ids.sensor}
                value={filterSensor}
                onChange={(e) => handleFilterChange('sensor_id', e.target.value)}
                className="select-field w-full"
              >
                <option value="">All sensors</option>
                <option value="local">This host</option>
                {sensorItems.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name}
                  </option>
                ))}
                {filterSensor && filterSensor !== 'local' && !sensorNames.has(filterSensor) && (
                  <option value={filterSensor}>{filterSensor}</option>
                )}
              </select>
            </div>
            <div>
              <label htmlFor={ids.incident} className="label-text">Incident ID</label>
              <input
                id={ids.incident}
                type="text"
                value={incidentInput}
                onChange={(e) => setIncidentInput(e.target.value.trim())}
                className="input-field w-full font-mono"
                placeholder="Any incident"
                spellCheck={false}
              />
            </div>
          </div>
        </div>
      )}

      {/* Error */}
      {eventsError && (
        <div role="alert" className="card p-4 border-red-500/30 bg-red-500/5 text-red-400 text-sm">
          {eventsError}
        </div>
      )}
      {linkedEventError && (
        <div role="alert" className="card p-4 border-red-500/30 bg-red-500/5 text-red-400 text-sm">
          Could not open the linked event: {linkedEventError}
        </div>
      )}

      {/* Table */}
      <div className="card overflow-hidden relative">
        {eventsLoading && events.length > 0 && (
          <div className="absolute inset-0 z-10 flex items-center justify-center bg-[#0e0e14]/60 backdrop-blur-xs">
            <div className="flex flex-col items-center gap-3 text-gray-400 text-sm">
              <div className="inline-block w-6 h-6 border-2 border-amber-500/30 border-t-amber-500 rounded-full animate-spin" />
              Loading events...
            </div>
          </div>
        )}
        {eventsLoading && events.length === 0 ? (
          <div className="p-12 text-center">
            <div className="inline-block w-6 h-6 border-2 border-amber-500/30 border-t-amber-500 rounded-full animate-spin" />
            <p className="mt-3 text-sm text-gray-500">Loading events...</p>
          </div>
        ) : events.length === 0 ? (
          <div className="p-12 text-center">
            <p className="text-sm text-gray-500">No events match your filters</p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead>
                <tr className="border-b border-[#2a2a3a]">
                  <th className="px-4 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                    Time
                  </th>
                  <th className="px-4 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                    Type
                  </th>
                  <th className="px-4 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                    Protocol
                  </th>
                  <th className="px-4 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                    Source IP
                  </th>
                  <th className="px-4 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                    Port
                  </th>
                  <th className="px-4 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                    Severity
                  </th>
                  <th className="px-4 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                    Details
                  </th>
                  <th className="px-4 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                    Incident
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#2a2a3a]/50">
                {events.map((event) => (
                    <tr
                      key={event.id}
                      className={clsx(
                        'cursor-pointer hover:bg-[#1c1c28] transition-colors',
                        panelOpen && selectedEvent?.id === event.id && 'bg-[#1c1c28]'
                      )}
                      onClick={() => openPanel(event)}
                    >
                      <td className="px-4 py-3 text-sm text-gray-400 whitespace-nowrap">
                        {/* The button makes the row reachable by keyboard;
                            the row click is a mouse convenience. */}
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            openPanel(event);
                          }}
                          className="text-left hover:text-gray-200 focus-visible:text-gray-200"
                          aria-haspopup="dialog"
                          aria-label={`View ${formatEventType(event.event_type)} event from ${event.source_ip} at ${formatDate(event.timestamp)}`}
                        >
                          {formatDate(event.timestamp, 'MMM d, HH:mm:ss')}
                        </button>
                      </td>
                      <td className="px-4 py-3 text-sm text-gray-300">
                        {formatEventType(event.event_type)}
                      </td>
                      <td className="px-4 py-3">
                        <ProtocolBadge protocol={event.protocol} />
                      </td>
                      <td className="px-4 py-3 text-sm font-mono text-amber-400 whitespace-nowrap">
                        {event.source_ip}
                        {event.is_internal && <InternalBadge className="ml-2" />}
                        {event.sensor_id && (
                          <span className="block text-xs text-gray-500 font-sans">
                            via {sensorNames.get(event.sensor_id) ?? event.sensor_id}
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-sm font-mono text-gray-400">
                        {event.destination_port || '-'}
                      </td>
                      <td className="px-4 py-3">
                        <SeverityBadge severity={event.severity} />
                      </td>
                      <td className="px-4 py-3 text-sm text-gray-500 max-w-xs truncate">
                        {summarizeEvent(event, 60) || '-'}
                      </td>
                      <td className="px-4 py-3 text-sm whitespace-nowrap">
                        {event.incident_id ? (
                          <Link
                            href={`/incidents/${encodeURIComponent(event.incident_id)}`}
                            onClick={(e) => e.stopPropagation()}
                            className="text-amber-400 hover:text-amber-300"
                          >
                            View
                          </Link>
                        ) : (
                          <span className="text-gray-600">-</span>
                        )}
                      </td>
                    </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Pagination */}
      {eventsPages > 1 && (
        <div className="flex items-center justify-between">
          <p className="text-sm text-gray-500">
            Page {eventsPage} of {eventsPages} ({eventsTotal} total)
          </p>
          <div className="flex items-center gap-2">
            <button
              onClick={() => loadEvents(eventsPage - 1)}
              disabled={eventsPage <= 1}
              className="btn-secondary flex items-center gap-1 text-sm disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <ChevronLeft className="w-4 h-4" />
              Previous
            </button>
            <button
              onClick={() => loadEvents(eventsPage + 1)}
              disabled={eventsPage >= eventsPages}
              className="btn-secondary flex items-center gap-1 text-sm disabled:opacity-40 disabled:cursor-not-allowed"
            >
              Next
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      )}

      {/* Slide-over panel */}
      {panelOpen && selectedEvent && (
        <>
          {/* Backdrop */}
          <div
            className="fixed inset-0 bg-black/40 z-40 transition-opacity"
            onClick={closePanel}
            aria-hidden="true"
          />

          {/* Panel */}
          <div
            ref={panelRef}
            role="dialog"
            aria-modal="true"
            aria-labelledby={panelTitleId}
            className="fixed inset-y-0 right-0 z-50 w-full max-w-lg bg-[#12121a] border-l border-[#2a2a3a] shadow-2xl overflow-y-auto animate-slide-in-right"
          >
            {/* Panel header */}
            <div className="sticky top-0 bg-[#12121a] border-b border-[#2a2a3a] px-6 py-4 flex items-center justify-between z-10">
              <div>
                <h2 id={panelTitleId} className="text-lg font-semibold text-gray-100">Event Detail</h2>
                <p className="text-xs text-gray-500 font-mono mt-0.5">
                  {selectedEvent.id}
                </p>
              </div>
              <button
                ref={closeButtonRef}
                type="button"
                onClick={closePanel}
                aria-label="Close event detail"
                className="p-1.5 rounded-lg hover:bg-[#2a2a3a] text-gray-400 hover:text-gray-200 transition-colors"
              >
                <X className="w-5 h-5" aria-hidden="true" />
              </button>
            </div>

            {/* Panel body */}
            <div className="px-6 py-5 space-y-6">
              {/* Summary badges */}
              <div className="flex flex-wrap items-center gap-2">
                <ProtocolBadge protocol={selectedEvent.protocol} />
                <SeverityBadge severity={selectedEvent.severity} />
                {selectedEvent.is_internal && <InternalBadge />}
                <span className="text-xs text-gray-500">
                  {formatRelativeTime(selectedEvent.timestamp)}
                </span>
              </div>

              {/* Fields */}
              <div className="space-y-3">
                <DetailRow label="Event Type" value={formatEventType(selectedEvent.event_type)} />
                <DetailRow label="Source IP" value={selectedEvent.source_ip} mono link={`/attackers/${encodeURIComponent(selectedEvent.source_ip)}`} />
                <DetailRow label="Source Port" value={selectedEvent.source_port?.toString() || 'N/A'} mono />
                <DetailRow label="Destination Port" value={selectedEvent.destination_port?.toString() || 'N/A'} mono />
                <DetailRow label="Timestamp" value={formatDate(selectedEvent.timestamp)} />
                {selectedEvent.session_id && (
                  <DetailRow label="Session" value={selectedEvent.session_id} mono link={`/sessions/${encodeURIComponent(selectedEvent.session_id)}`} />
                )}
                {selectedEvent.incident_id && (
                  <DetailRow label="Incident" value={selectedEvent.incident_id} mono link={`/incidents/${encodeURIComponent(selectedEvent.incident_id)}`} />
                )}
                {selectedEvent.sensor_id && (
                  <DetailRow label="Sensor" value={sensorNames.get(selectedEvent.sensor_id) ?? selectedEvent.sensor_id} />
                )}
                {selectedEvent.user_agent && (
                  <DetailRow label="User Agent" value={revealControlChars(selectedEvent.user_agent, { multiline: false })} />
                )}
              </div>

              {/* Details JSON */}
              {selectedEvent.details && (
                <div>
                  <span className="text-xs font-medium text-gray-500 uppercase tracking-wider">
                    Details
                  </span>
                  <div className="mt-2">
                    <EventDetailView event={selectedEvent} />
                  </div>
                </div>
              )}

              {/* Raw payload */}
              {selectedEvent.raw_payload && (
                <div>
                  <span className="text-xs font-medium text-gray-500 uppercase tracking-wider">
                    Raw Payload
                  </span>
                  <pre className="mt-1 text-sm font-mono text-gray-400 bg-[#0a0a0f] rounded-lg p-3 overflow-auto max-h-32">
                    {revealControlChars(selectedEvent.raw_payload)}
                  </pre>
                </div>
              )}

              {/* Geolocation */}
              {selectedEvent.geolocation && (
                <div>
                  <span className="text-xs font-medium text-gray-500 uppercase tracking-wider">
                    Geolocation
                  </span>
                  <div className="mt-1 text-sm text-gray-400 bg-[#0a0a0f] rounded-lg p-3 space-y-1">
                    <GeoDisplay geo={selectedEvent.geolocation} />
                  </div>
                </div>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Sub-components
// ---------------------------------------------------------------------------

function countryFlag(code?: string): string {
  if (!code || code.length !== 2) return '';
  const offset = 0x1F1E6 - 65;
  return String.fromCodePoint(
    code.codePointAt(0)! + offset,
    code.codePointAt(1)! + offset,
  );
}

function GeoDisplay({ geo }: { geo: Record<string, unknown> }) {
  const country = geo.country as string | undefined;
  const countryCode = geo.country_code as string | undefined;
  const city = geo.city as string | undefined;
  const isp = geo.isp as string | undefined;
  const org = geo.org as string | undefined;
  const lat = geo.lat as number | undefined;
  const lon = geo.lon as number | undefined;

  return (
    <>
      {country && (
        <p className="text-gray-300">
          {countryFlag(countryCode)} {country}
          {city ? `, ${city}` : ''}
        </p>
      )}
      {(isp || org) && (
        <p className="text-gray-500 text-xs">
          {[isp, org].filter(Boolean).join(' / ')}
        </p>
      )}
      {lat != null && lon != null && (
        <p className="text-gray-600 text-xs font-mono">
          {lat.toFixed(4)}, {lon.toFixed(4)}
        </p>
      )}
    </>
  );
}

function DetailRow({
  label,
  value,
  mono = false,
  link,
}: {
  label: string;
  value: string;
  mono?: boolean;
  link?: string;
}) {
  return (
    <div>
      <span className="text-xs font-medium text-gray-500 uppercase tracking-wider">
        {label}
      </span>
      {link ? (
        <Link href={link} className={clsx('text-sm text-amber-400 hover:text-amber-300 mt-0.5 block transition-colors', mono && 'font-mono')}>
          {value}
        </Link>
      ) : (
        <p className={clsx('text-sm text-gray-300 mt-0.5', mono && 'font-mono')}>
          {value}
        </p>
      )}
    </div>
  );
}

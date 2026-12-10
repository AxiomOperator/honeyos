'use client';

import React, { useEffect, useCallback } from 'react';
import {
  Terminal,
  ChevronLeft,
  ChevronRight,
} from 'lucide-react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useShallow } from 'zustand/react/shallow';
import { useStore } from '@/stores/useStore';
import ProtocolBadge from '@/components/ui/ProtocolBadge';
import { formatDuration, formatRelativeTime } from '@/utils/formatters';
import { useUrlFilters } from '@/utils/useUrlFilters';
import SensorFilter from '@/components/shared/SensorFilter';
import { PROTOCOLS } from '@/lib/constants';
import clsx from 'clsx';

const statusConfig: Record<string, { bg: string; text: string; dot: string }> = {
  active: {
    bg: 'bg-green-500/15 border-green-500/30',
    text: 'text-green-400',
    dot: 'bg-green-500',
  },
  completed: {
    bg: 'bg-gray-500/15 border-gray-500/30',
    text: 'text-gray-400',
    dot: 'bg-gray-500',
  },
  terminated: {
    bg: 'bg-red-500/15 border-red-500/30',
    text: 'text-red-400',
    dot: 'bg-red-500',
  },
};

interface SessionsListProps {
  /** Protocol from the URL path segment, e.g. /sessions/type/rdp */
  pathProtocol?: string;
}

export default function SessionsList({ pathProtocol }: SessionsListProps) {
  const {
    sessions,
    sessionsTotal,
    sessionsPage,
    sessionsPages,
    sessionsLoading,
    sessionsError,
    fetchSessions,
  } = useStore(
    useShallow((s) => ({
      sessions: s.sessions,
      sessionsTotal: s.sessionsTotal,
      sessionsPage: s.sessionsPage,
      sessionsPages: s.sessionsPages,
      sessionsLoading: s.sessionsLoading,
      sessionsError: s.sessionsError,
      fetchSessions: s.fetchSessions,
    }))
  );
  const sensors = useStore((s) => s.sensors);
  const fetchSensors = useStore((s) => s.fetchSensors);
  const hasSensorSessions = sessions.some((x) => x.sensor_id);
  useEffect(() => {
    // Names for sessions recorded by remote sensors.
    if (hasSensorSessions) void fetchSensors();
  }, [hasSensorSessions, fetchSensors]);
  const sensorNames = new Map((sensors?.items ?? []).map((x) => [x.id, x.name]));

  const router = useRouter();
  const { getParam, setParam } = useUrlFilters();

  // Path-based protocol takes precedence over query param
  const filterProtocol = pathProtocol || getParam('protocol');
  const filterStatus = getParam('status');
  const filterSensor = getParam('sensor_id');

  const loadSessions = useCallback(
    (page: number = 1) => {
      fetchSessions({
        page,
        per_page: 20,
        protocol: filterProtocol || undefined,
        status: filterStatus || undefined,
        sensor_id: filterSensor || undefined,
      });
    },
    [fetchSessions, filterProtocol, filterStatus, filterSensor]
  );

  useEffect(() => {
    loadSessions(1);
  }, [loadSessions]);

  const handleProtocolChange = (value: string) => {
    if (value) {
      const statusQs = filterStatus ? `?status=${filterStatus}` : '';
      router.push(`/sessions/type/${value}${statusQs}`);
    } else {
      const statusQs = filterStatus ? `?status=${filterStatus}` : '';
      router.push(`/sessions${statusQs}`);
    }
  };

  const handleStatusChange = (value: string) => {
    if (pathProtocol) {
      const statusQs = value ? `?status=${value}` : '';
      router.push(`/sessions/type/${pathProtocol}${statusQs}`);
    } else {
      setParam('status', value);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h1 className="text-2xl font-bold text-gray-100">Sessions</h1>
        <p className="text-sm text-gray-500 mt-1">
          {sessionsTotal} total sessions recorded
        </p>
      </div>

      {/* Filters */}
      <div className="flex items-center gap-3">
        <select
          value={filterProtocol}
          onChange={(e) => handleProtocolChange(e.target.value)}
          className="select-field text-sm"
          aria-label="Protocol"
        >
          <option value="">All protocols</option>
          {PROTOCOLS.map((p) => (
            <option key={p} value={p}>
              {p.toUpperCase()}
            </option>
          ))}
        </select>
        <select
          value={filterStatus}
          onChange={(e) => handleStatusChange(e.target.value)}
          className="select-field text-sm"
          aria-label="Status"
        >
          <option value="">All statuses</option>
          <option value="active">Active</option>
          <option value="completed">Completed</option>
          <option value="terminated">Terminated</option>
        </select>
        <SensorFilter value={filterSensor} onChange={(v) => setParam('sensor_id', v)} />
        {sessionsLoading && (
          <div className="inline-block w-4 h-4 border-2 border-amber-500/30 border-t-amber-500 rounded-full animate-spin" />
        )}
      </div>

      {/* Error */}
      {sessionsError && (
        <div className="card p-4 border-red-500/30 bg-red-500/5 text-red-400 text-sm">
          {sessionsError}
        </div>
      )}

      {/* Session cards */}
      {sessionsLoading && sessions.length === 0 ? (
        <div className="card p-12 text-center">
          <div className="inline-block w-6 h-6 border-2 border-amber-500/30 border-t-amber-500 rounded-full animate-spin" />
          <p className="mt-3 text-sm text-gray-500">Loading sessions...</p>
        </div>
      ) : sessions.length === 0 ? (
        <div className="card p-12 text-center text-sm text-gray-600">
          No sessions found
        </div>
      ) : (
        <div className="space-y-3">
          {sessions.map((session) => {
            const sc =
              statusConfig[session.status] || statusConfig.completed;

            return (
              <Link
                key={session.id}
                href={`/sessions/${encodeURIComponent(session.id)}`}
                className="card-hover p-4 block"
              >
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-4">
                    <div className="w-10 h-10 rounded-lg bg-[#0a0a0f] flex items-center justify-center">
                      <Terminal className="w-5 h-5 text-amber-500" />
                    </div>
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-sm text-amber-400">
                          {session.source_ip}
                        </span>
                        <ProtocolBadge protocol={session.protocol} />
                        {session.sensor_id && (
                          <span className="text-xs text-gray-500">
                            via {sensorNames.get(session.sensor_id) ?? session.sensor_id}
                          </span>
                        )}
                        <span
                          className={clsx(
                            'inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-xs font-medium border',
                            sc.bg,
                            sc.text
                          )}
                        >
                          <span
                            className={clsx(
                              'w-1.5 h-1.5 rounded-full',
                              sc.dot,
                              session.status === 'active' && 'animate-pulse'
                            )}
                          />
                          {session.status}
                        </span>
                      </div>
                      <div className="flex items-center gap-4 mt-1 text-xs text-gray-500">
                        <span>
                          Started{' '}
                          {formatRelativeTime(session.start_time)}
                        </span>
                        <span>
                          Duration: {formatDuration(session.duration_seconds)}
                        </span>
                        <span>{session.commands_count} commands</span>
                      </div>
                    </div>
                  </div>
                  <ChevronRight className="w-5 h-5 text-gray-600" aria-hidden="true" />
                </div>
              </Link>
            );
          })}
        </div>
      )}

      {/* Pagination */}
      {sessionsPages > 1 && (
        <div className="flex items-center justify-between">
          <p className="text-sm text-gray-500">
            Page {sessionsPage} of {sessionsPages}
          </p>
          <div className="flex items-center gap-2">
            <button
              onClick={() => loadSessions(sessionsPage - 1)}
              disabled={sessionsPage <= 1}
              className="btn-secondary flex items-center gap-1 text-sm disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <ChevronLeft className="w-4 h-4" />
              Previous
            </button>
            <button
              onClick={() => loadSessions(sessionsPage + 1)}
              disabled={sessionsPage >= sessionsPages}
              className="btn-secondary flex items-center gap-1 text-sm disabled:opacity-40 disabled:cursor-not-allowed"
            >
              Next
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

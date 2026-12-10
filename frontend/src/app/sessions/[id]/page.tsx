'use client';

import React, { useEffect, useState } from 'react';
import { useParams } from 'next/navigation';
import {
  Terminal,
  Clock,
  Hash,
  Shield,
  KeyRound,
} from 'lucide-react';
import ProtocolBadge from '@/components/ui/ProtocolBadge';
import SessionPlayer from '@/components/shared/SessionPlayer';
import { formatDate, formatDuration, revealControlChars, safeExternalUrl } from '@/utils/formatters';
import { ApiRequestError, getSession, getFeatures, identifyMalware } from '@/lib/api';
import type { Session } from '@/lib/api';
import { useStore } from '@/stores/useStore';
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

interface LoadResult {
  id: string;
  session: Session | null;
  error: string | null;
}

export default function SessionDetailPage() {
  // Next 16 passes `params` to pages as a Promise; reading it synchronously
  // yields undefined. useParams() is the client-component way to get it.
  const { id } = useParams<{ id: string }>();
  const readOnly = useStore((s) => s.readOnly);
  const [result, setResult] = useState<LoadResult | null>(null);
  const [threatfoxAvailable, setThreatfoxAvailable] = useState<boolean | null>(null);
  const [threatFailure, setThreatFailure] = useState<{ id: string; message: string } | null>(null);

  useEffect(() => {
    let cancelled = false;
    getSession(id)
      .then((data) => {
        if (!cancelled) setResult({ id, session: data, error: null });
      })
      .catch((err) => {
        if (!cancelled) {
          setResult({
            id,
            session: null,
            error: err instanceof Error ? err.message : 'Failed to load session',
          });
        }
      });
    return () => {
      cancelled = true;
    };
  }, [id]);

  useEffect(() => {
    getFeatures()
      .then((f) => setThreatfoxAvailable(f.threatfox))
      .catch(() => setThreatfoxAvailable(false));
  }, []);

  // A result for a different id is stale: we are still loading this one.
  const loading = !result || result.id !== id;
  const session = loading ? null : result.session;
  const error = loading ? null : result.error;

  const sessionId = session?.id;
  const hasThreatIntel = !!session?.threat_intel;
  // Read-only (demo) instances do not spend the operator's abuse.ch quota.
  const canCheckThreats = threatfoxAvailable === true && !readOnly;
  const threatError =
    sessionId && threatFailure?.id === sessionId ? threatFailure.message : null;
  const threatChecking = !!sessionId && !hasThreatIntel && canCheckThreats && !threatError;

  // Auto-trigger threat intel check when a key is available and there are
  // no cached results.
  useEffect(() => {
    if (!sessionId || hasThreatIntel || !canCheckThreats) return;
    let cancelled = false;
    identifyMalware(sessionId)
      .then((intel) => {
        if (cancelled) return;
        setResult((r) =>
          r && r.session && r.session.id === sessionId
            ? { ...r, session: { ...r.session, threat_intel: intel } }
            : r
        );
      })
      .catch((err) => {
        if (cancelled) return;
        const message =
          err instanceof ApiRequestError && err.status === 409
            ? 'A threat intelligence lookup for this session is already running. Reload the page in a moment to see the results.'
            : 'Failed to check threat intelligence';
        setThreatFailure({ id: sessionId, message });
      });
    return () => {
      cancelled = true;
    };
  }, [sessionId, hasThreatIntel, canCheckThreats]);

  if (loading) {
    return (
      <div className="card p-12 text-center">
        <div className="inline-block w-6 h-6 border-2 border-amber-500/30 border-t-amber-500 rounded-full animate-spin" />
        <p className="mt-3 text-sm text-gray-500">Loading session...</p>
      </div>
    );
  }

  if (error || !session) {
    return (
      <div className="space-y-6">
        <div className="card p-12 text-center">
          <p className="text-sm text-red-400">{error || 'Session not found'}</p>
        </div>
      </div>
    );
  }

  const sc = statusConfig[session.status] || statusConfig.completed;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-100">
          Session Detail
        </h1>
        <p className="text-sm text-gray-500 font-mono mt-1">
          {session.id}
        </p>
      </div>

      {/* Session info cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="card p-4">
          <span className="text-xs text-gray-500 uppercase tracking-wider">
            Source IP
          </span>
          <p className="text-lg font-mono text-amber-400 mt-1">
            {session.source_ip}
          </p>
        </div>
        <div className="card p-4">
          <span className="text-xs text-gray-500 uppercase tracking-wider">
            Protocol
          </span>
          <div className="mt-2">
            <ProtocolBadge protocol={session.protocol} />
          </div>
        </div>
        <div className="card p-4">
          <span className="text-xs text-gray-500 uppercase tracking-wider">
            Duration
          </span>
          <p className="text-lg text-gray-200 mt-1 flex items-center gap-2">
            <Clock className="w-4 h-4 text-gray-500" />
            {formatDuration(session.duration_seconds)}
          </p>
        </div>
        <div className="card p-4">
          <span className="text-xs text-gray-500 uppercase tracking-wider">
            Status
          </span>
          <div className="mt-2">
            <span
              className={clsx(
                'inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-medium border',
                sc.bg,
                sc.text
              )}
            >
              <span className={clsx('w-1.5 h-1.5 rounded-full', sc.dot)} />
              {session.status.charAt(0).toUpperCase() +
                session.status.slice(1)}
            </span>
          </div>
        </div>
      </div>

      {/* Timeline */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 text-sm">
        <div className="card p-4">
          <span className="text-xs text-gray-500 uppercase tracking-wider">
            Start Time
          </span>
          <p className="text-gray-300 mt-1">
            {formatDate(session.start_time)}
          </p>
        </div>
        <div className="card p-4">
          <span className="text-xs text-gray-500 uppercase tracking-wider">
            End Time
          </span>
          <p className="text-gray-300 mt-1">
            {session.end_time
              ? formatDate(session.end_time)
              : 'Still active'}
          </p>
        </div>
        <div className="card p-4">
          <span className="text-xs text-gray-500 uppercase tracking-wider flex items-center gap-1">
            <Hash className="w-3 h-3" />
            Commands Count
          </span>
          <p className="text-gray-300 mt-1 font-mono">
            {session.commands_count}
          </p>
        </div>
      </div>

      {/* Session replay */}
      <div className="card p-5">
        <h3 className="text-sm font-semibold text-gray-200 mb-4 flex items-center gap-2">
          <Terminal className="w-4 h-4 text-amber-500" />
          Session Replay
        </h3>
        <SessionPlayer
          commands={session.commands}
          keystrokes={session.keystrokes}
        />
      </div>

      {/* File transfers */}
      {session.file_transfers &&
        session.file_transfers.length > 0 && (
          <div className="card">
            <div className="px-5 py-4 border-b border-[#2a2a3a]">
              <h3 className="text-sm font-semibold text-gray-200">
                File Transfers
              </h3>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full">
                <thead>
                  <tr className="border-b border-[#2a2a3a]">
                    <th className="px-5 py-3 text-left text-xs font-medium text-gray-500 uppercase">
                      Filename
                    </th>
                    <th className="px-5 py-3 text-left text-xs font-medium text-gray-500 uppercase">
                      Direction
                    </th>
                    <th className="px-5 py-3 text-left text-xs font-medium text-gray-500 uppercase">
                      Size
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#2a2a3a]/50">
                  {session.file_transfers.map((ft, idx) => (
                    <tr key={idx} className="hover:bg-[#1c1c28]">
                      <td className="px-5 py-3 text-sm font-mono text-gray-300 break-all">
                        {revealControlChars(ft.filename, { multiline: false })}
                      </td>
                      <td className="px-5 py-3 text-sm text-gray-400">
                        {ft.direction}
                      </td>
                      <td className="px-5 py-3 text-sm font-mono text-gray-400">
                        {ft.size} bytes
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

      {/* Threat Intelligence — always visible */}
      <div className="card">
        <div className="px-5 py-4 border-b border-[#2a2a3a]">
          <h3 className="text-sm font-semibold text-gray-200 flex items-center gap-2">
            <Shield className="w-4 h-4 text-amber-500" />
            Threat Intelligence
          </h3>
        </div>
        {threatfoxAvailable === false ? (
          <div className="px-5 py-8 text-center">
            <KeyRound className="w-5 h-5 text-gray-600 mx-auto mb-2" />
            <p className="text-sm text-gray-500">
              Add your{' '}
              <a
                href="https://auth.abuse.ch"
                target="_blank"
                rel="noopener noreferrer"
                className="text-amber-500 hover:underline"
              >
                abuse.ch
              </a>{' '}
              auth key to enable threat intelligence
            </p>
            <p className="text-xs text-gray-600 mt-1">
              Set <code className="text-gray-400">ABUSECH_API_KEY</code> in your environment
            </p>
          </div>
        ) : readOnly && !session.threat_intel ? (
          <div className="px-5 py-8 text-center text-sm text-gray-500">
            Threat intelligence lookups are disabled in read-only mode
          </div>
        ) : threatChecking || threatfoxAvailable === null ? (
          <div className="px-5 py-8 text-center">
            <div className="inline-block w-5 h-5 border-2 border-amber-500/30 border-t-amber-500 rounded-full animate-spin" />
            <p className="mt-2 text-sm text-gray-500">
              Checking URLhaus &amp; ThreatFox...
            </p>
          </div>
        ) : threatError ? (
          <div className="px-5 py-8 text-center text-sm text-gray-500">
            {threatError}
          </div>
        ) : session.threat_intel ? (
          <>
            {session.threat_intel.matches.length > 0 ? (
              <div className="overflow-x-auto">
                <table className="w-full">
                  <thead>
                    <tr className="border-b border-[#2a2a3a]">
                      <th className="px-5 py-3 text-left text-xs font-medium text-gray-500 uppercase">
                        IOC
                      </th>
                      <th className="px-5 py-3 text-left text-xs font-medium text-gray-500 uppercase">
                        Source
                      </th>
                      <th className="px-5 py-3 text-left text-xs font-medium text-gray-500 uppercase">
                        Malware
                      </th>
                      <th className="px-5 py-3 text-left text-xs font-medium text-gray-500 uppercase">
                        Threat Type
                      </th>
                      <th className="px-5 py-3 text-left text-xs font-medium text-gray-500 uppercase">
                        Confidence
                      </th>
                      <th className="px-5 py-3 text-left text-xs font-medium text-gray-500 uppercase">
                        First Seen
                      </th>
                      <th className="px-5 py-3 text-left text-xs font-medium text-gray-500 uppercase">
                        Tags
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#2a2a3a]/50">
                    {session.threat_intel.matches.map((m, idx) => {
                      // References come from third-party submissions: only
                      // link real http(s) URLs.
                      const referenceUrl = safeExternalUrl(m.reference);
                      const iocText = revealControlChars(m.ioc, { multiline: false });
                      return (
                      <tr key={idx} className="hover:bg-[#1c1c28]">
                        <td className="px-5 py-3 text-sm font-mono text-amber-400 break-all">
                          {referenceUrl ? (
                            <a
                              href={referenceUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="hover:underline"
                            >
                              {iocText}
                            </a>
                          ) : (
                            iocText
                          )}
                        </td>
                        <td className="px-5 py-3 text-sm">
                          <span
                            className={clsx(
                              'inline-flex px-2 py-0.5 rounded-full text-xs font-medium',
                              m.source === 'urlhaus'
                                ? 'bg-blue-500/15 text-blue-400 border border-blue-500/30'
                                : 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/30'
                            )}
                          >
                            {m.source === 'urlhaus' ? 'URLhaus' : 'ThreatFox'}
                          </span>
                        </td>
                        <td className="px-5 py-3 text-sm text-red-400 font-medium">
                          {m.malware}
                        </td>
                        <td className="px-5 py-3 text-sm text-gray-400">
                          {m.threat_type}
                        </td>
                        <td className="px-5 py-3 text-sm text-gray-300">
                          {m.confidence_level > 0 ? `${m.confidence_level}%` : '\u2014'}
                        </td>
                        <td className="px-5 py-3 text-sm text-gray-400">
                          {m.first_seen}
                        </td>
                        <td className="px-5 py-3 text-sm">
                          <div className="flex flex-wrap gap-1">
                            {m.tags.map((tag, ti) => (
                              <span
                                key={ti}
                                className="px-1.5 py-0.5 text-xs rounded-sm bg-gray-700/50 text-gray-400"
                              >
                                {tag}
                              </span>
                            ))}
                          </div>
                        </td>
                      </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="px-5 py-8 text-center text-sm text-gray-500">
                No known threats found for{' '}
                {session.threat_intel.iocs_searched.length} IOC
                {session.threat_intel.iocs_searched.length !== 1
                  ? 's'
                  : ''}{' '}
                searched
              </div>
            )}
            <div className="px-5 py-3 border-t border-[#2a2a3a] text-xs text-gray-600">
              Analyzed {formatDate(session.threat_intel.analyzed_at)} via
              abuse.ch (ThreatFox + URLhaus)
              {session.threat_intel.truncated && (
                <span className="block mt-1 text-amber-500/80">
                  This session contained more indicators than are looked up
                  per session; only the first{' '}
                  {session.threat_intel.iocs_searched.length} were checked.
                </span>
              )}
            </div>
          </>
        ) : null}
      </div>
    </div>
  );
}

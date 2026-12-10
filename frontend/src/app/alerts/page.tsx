'use client';

import React, { useEffect, useState } from 'react';
import { useShallow } from 'zustand/react/shallow';
import {
  Bell,
  Plus,
  Send,
  Power,
  PowerOff,
  Pencil,
  Trash2,
  CheckCircle,
  XCircle,
} from 'lucide-react';
import { useStore } from '@/stores/useStore';
import {
  getAlertChannels,
  updateAlert,
  deleteAlert,
  testAlert as testAlertApi,
} from '@/lib/api';
import type { Alert, AlertChannels } from '@/lib/api';
import { formatEventType } from '@/lib/constants';
import { describeAlertConfig } from '@/lib/alerts';
import { BUILTIN_NOTIFICATION_LABELS, CHANNEL_LABELS } from '@/lib/alertForm';
import AlertFormModal, { alertTypeIcons } from '@/components/alerts/AlertFormModal';
import { formatRelativeTime, formatNumber } from '@/utils/formatters';
import clsx from 'clsx';

export default function AlertsPage() {
  const { alerts, alertsLoading, alertsError, fetchAlerts, readOnly } = useStore(
    useShallow((s) => ({
      alerts: s.alerts,
      alertsLoading: s.alertsLoading,
      alertsError: s.alertsError,
      fetchAlerts: s.fetchAlerts,
      readOnly: s.readOnly,
    }))
  );

  const [channels, setChannels] = useState<AlertChannels | null>(null);
  const [channelsError, setChannelsError] = useState<string | null>(null);
  // null: closed; 'new': creating; an Alert: editing it.
  const [editing, setEditing] = useState<Alert | 'new' | null>(null);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [testResult, setTestResult] = useState<{
    id: string;
    success: boolean;
    message: string;
  } | null>(null);
  const [togglingId, setTogglingId] = useState<string | null>(null);
  const [toggleError, setToggleError] = useState<{ id: string; message: string } | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  useEffect(() => {
    fetchAlerts();
  }, [fetchAlerts]);

  useEffect(() => {
    let active = true;
    getAlertChannels()
      .then((c) => {
        if (active) setChannels(c);
      })
      .catch((err) => {
        if (active) setChannelsError(err instanceof Error ? err.message : 'Failed to load channel types');
      });
    return () => {
      active = false;
    };
  }, []);

  const openModal = () => setEditing('new');

  const handleToggle = async (alert: Alert) => {
    setTogglingId(alert.id);
    setToggleError(null);
    try {
      await updateAlert(alert.id, { enabled: !alert.enabled });
      await fetchAlerts();
    } catch (err) {
      setToggleError({
        id: alert.id,
        message: err instanceof Error ? err.message : 'Failed to update alert',
      });
    } finally {
      setTogglingId(null);
    }
  };

  const handleDelete = async (alert: Alert) => {
    if (!window.confirm(`Delete alert "${alert.name}"? This cannot be undone.`)) return;
    setDeletingId(alert.id);
    setToggleError(null);
    try {
      await deleteAlert(alert.id);
      await fetchAlerts();
    } catch (err) {
      setToggleError({
        id: alert.id,
        message: err instanceof Error ? err.message : 'Failed to delete alert',
      });
    } finally {
      setDeletingId(null);
    }
  };

  const handleTest = async (alert: Alert) => {
    setTestingId(alert.id);
    setTestResult(null);
    try {
      const result = await testAlertApi(alert.id);
      setTestResult({ id: alert.id, ...result });
    } catch (err) {
      setTestResult({
        id: alert.id,
        success: false,
        message: err instanceof Error ? err.message : 'Test failed',
      });
    } finally {
      setTestingId(null);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-gray-100">Alerts</h1>
          <p className="text-sm text-gray-500 mt-1">
            Configure notification channels for intrusion alerts
          </p>
        </div>
        <button
          type="button"
          onClick={openModal}
          disabled={readOnly || !channels}
          className="btn-primary flex items-center gap-2 text-sm disabled:opacity-40 disabled:cursor-not-allowed"
        >
          <Plus className="w-4 h-4" />
          Add Alert
        </button>
      </div>

      {channels && channels.builtin_notifications.length > 0 && (
        <p className="text-xs text-gray-500">
          Every enabled channel also gets HoneyOS&apos;s built-in notifications (when{' '}
          {channels.builtin_notifications.map((n) => BUILTIN_NOTIFICATION_LABELS[n] ?? formatEventType(n)).join(', ')}
          ) unless you turn them off for that channel.
        </p>
      )}
      {channelsError && (
        <div role="alert" className="card p-4 border-red-500/30 bg-red-500/5 text-red-400 text-sm">
          {channelsError}
        </div>
      )}

      {/* Error */}
      {alertsError && (
        <div className="card p-4 border-red-500/30 bg-red-500/5 text-red-400 text-sm">
          {alertsError}
        </div>
      )}

      {/* Loading */}
      {alertsLoading && alerts.length === 0 ? (
        <div className="card p-12 text-center">
          <div className="inline-block w-6 h-6 border-2 border-amber-500/30 border-t-amber-500 rounded-full animate-spin" />
          <p className="mt-3 text-sm text-gray-500">Loading alerts...</p>
        </div>
      ) : alerts.length === 0 ? (
        <div className="card p-12 text-center">
          <Bell className="w-12 h-12 text-gray-700 mx-auto mb-4" />
          <h3 className="text-lg font-medium text-gray-400 mb-2">
            No alerts configured
          </h3>
          <p className="text-sm text-gray-600 mb-6">
            Set up notification channels to be alerted when intrusions are detected.
          </p>
          <button
            type="button"
            onClick={openModal}
            disabled={readOnly || !channels}
            className="btn-primary inline-flex items-center gap-2 text-sm disabled:opacity-40 disabled:cursor-not-allowed"
          >
            <Plus className="w-4 h-4" />
            Add Alert
          </button>
        </div>
      ) : (
        /* Alert list */
        <div className="space-y-3">
          {alerts.map((alert) => {
            const TypeIcon =
              alertTypeIcons[alert.alert_type] || Bell;
            const typeLabel =
              CHANNEL_LABELS[alert.alert_type] || alert.alert_type;
            const tr = testResult?.id === alert.id ? testResult : null;

            return (
              <div
                key={alert.id}
                className={clsx(
                  'card p-5 transition-all duration-200',
                  alert.enabled
                    ? 'border-[#2a2a3a] hover:border-amber-500/20'
                    : 'border-[#2a2a3a]/50 opacity-60'
                )}
              >
                <div className="flex items-start justify-between">
                  <div className="flex items-start gap-4">
                    <div
                      className={clsx(
                        'w-10 h-10 rounded-lg flex items-center justify-center',
                        alert.enabled
                          ? 'bg-amber-500/10 text-amber-500'
                          : 'bg-gray-500/10 text-gray-600'
                      )}
                    >
                      <TypeIcon className="w-5 h-5" />
                    </div>
                    <div>
                      <div className="flex items-center gap-2">
                        <h3 className="font-semibold text-gray-100">
                          {alert.name}
                        </h3>
                        <span className="px-2 py-0.5 rounded-md text-xs font-medium bg-[#1c1c28] text-gray-400 border border-[#2a2a3a]">
                          {typeLabel}
                        </span>
                      </div>
                      <div className="flex items-center gap-4 mt-2 text-xs text-gray-500">
                        <span>
                          Sent {formatNumber(alert.send_count)} times
                        </span>
                        <span>
                          Last sent:{' '}
                          {alert.last_sent
                            ? formatRelativeTime(alert.last_sent)
                            : 'Never'}
                        </span>
                      </div>

                      {/* Config summary (credentials masked) */}
                      {alert.config && (
                        <div className="mt-2 text-xs text-gray-600 font-mono break-all">
                          {describeAlertConfig(alert.config).map(([k, v]) => (
                            <span key={k} className="mr-3">
                              {k}: {v}
                            </span>
                          ))}
                        </div>
                      )}

                      {/* Conditions badges */}
                      <div className="mt-2 flex flex-wrap items-center gap-1.5">
                        {(() => {
                          const cond = (alert.conditions || {}) as Record<string, unknown>;
                          const hasConditions = Object.keys(cond).some((k) => k !== 'builtin_notifications');
                          const builtinOff = cond.builtin_notifications === false;
                          if (!hasConditions) {
                            return (
                              <span className="text-xs text-gray-600">
                                Matches: All events{builtinOff ? ' · built-in notifications off' : ''}
                              </span>
                            );
                          }
                          const badges: React.ReactNode[] = [];
                          if (cond.protocol) {
                            badges.push(
                              <span key="proto" className="px-2 py-0.5 rounded-sm text-xs bg-blue-500/10 text-blue-400 border border-blue-500/20">
                                Protocol: {String(cond.protocol).toUpperCase()}
                              </span>
                            );
                          }
                          if (cond.severity) {
                            const sevs = Array.isArray(cond.severity) ? cond.severity : [cond.severity];
                            badges.push(
                              <span key="sev" className="px-2 py-0.5 rounded-sm text-xs bg-orange-500/10 text-orange-400 border border-orange-500/20">
                                Severity: {sevs.join(', ')}
                              </span>
                            );
                          }
                          if (cond.event_type) {
                            badges.push(
                              <span key="evt" className="px-2 py-0.5 rounded-sm text-xs bg-purple-500/10 text-purple-400 border border-purple-500/20">
                                Event: {formatEventType(String(cond.event_type))}
                              </span>
                            );
                          }
                          if (cond.source_ip) {
                            badges.push(
                              <span key="ip" className="px-2 py-0.5 rounded-sm text-xs bg-green-500/10 text-green-400 border border-green-500/20">
                                IP: {String(cond.source_ip)}
                              </span>
                            );
                          }
                          if (builtinOff) {
                            badges.push(
                              <span key="builtin" className="px-2 py-0.5 rounded-sm text-xs bg-gray-500/10 text-gray-400 border border-gray-500/20">
                                Built-in notifications off
                              </span>
                            );
                          }
                          return badges;
                        })()}
                      </div>

                      {/* Test result */}
                      {tr && (
                        <div
                          className={clsx(
                            'mt-2 flex items-center gap-2 text-xs',
                            tr.success ? 'text-green-400' : 'text-red-400'
                          )}
                        >
                          {tr.success ? (
                            <CheckCircle className="w-3.5 h-3.5" />
                          ) : (
                            <XCircle className="w-3.5 h-3.5" />
                          )}
                          {tr.message}
                        </div>
                      )}
                      {toggleError?.id === alert.id && (
                        <div role="alert" className="mt-2 flex items-center gap-2 text-xs text-red-400">
                          <XCircle className="w-3.5 h-3.5" aria-hidden="true" />
                          {toggleError.message}
                        </div>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setEditing(alert)}
                      disabled={readOnly || !channels}
                      className="p-2 rounded-md text-gray-400 hover:text-gray-200 hover:bg-[#1c1c28] transition-colors disabled:opacity-40"
                      title="Edit"
                      aria-label={`Edit alert ${alert.name}`}
                    >
                      <Pencil className="w-4 h-4" aria-hidden="true" />
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDelete(alert)}
                      disabled={readOnly || deletingId === alert.id}
                      className="p-2 rounded-md text-gray-400 hover:text-red-400 hover:bg-red-500/10 transition-colors disabled:opacity-40"
                      title="Delete"
                      aria-label={`Delete alert ${alert.name}`}
                    >
                      <Trash2 className="w-4 h-4" aria-hidden="true" />
                    </button>
                    <button
                      type="button"
                      onClick={() => handleTest(alert)}
                      disabled={readOnly || testingId === alert.id || !alert.enabled}
                      className="btn-secondary flex items-center gap-1.5 text-xs disabled:opacity-40"
                    >
                      <Send className="w-3.5 h-3.5" />
                      {testingId === alert.id ? 'Testing...' : 'Test'}
                    </button>
                    <button
                      type="button"
                      onClick={() => handleToggle(alert)}
                      disabled={readOnly || togglingId === alert.id}
                      className={clsx(
                        'p-2 rounded-md transition-colors',
                        alert.enabled
                          ? 'text-green-400 hover:bg-green-500/10'
                          : 'text-gray-600 hover:bg-gray-500/10'
                      )}
                      title={alert.enabled ? 'Disable' : 'Enable'}
                      aria-label={`${alert.enabled ? 'Disable' : 'Enable'} alert ${alert.name}`}
                      aria-pressed={alert.enabled}
                    >
                      {alert.enabled ? (
                        <Power className="w-4 h-4" aria-hidden="true" />
                      ) : (
                        <PowerOff className="w-4 h-4" aria-hidden="true" />
                      )}
                    </button>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {editing && channels && (
        <AlertFormModal
          channels={channels}
          alert={editing === 'new' ? null : editing}
          readOnly={readOnly}
          onClose={() => setEditing(null)}
          onSaved={async () => {
            setEditing(null);
            await fetchAlerts();
          }}
        />
      )}
    </div>
  );
}

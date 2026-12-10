'use client';

import React, { useEffect, useId, useState } from 'react';
import { useShallow } from 'zustand/react/shallow';
import {
  Bell,
  Plus,
  X,
  Send,
  Power,
  PowerOff,
  Mail,
  Globe,
  MessageSquare,
  Smartphone,
  CheckCircle,
  XCircle,
} from 'lucide-react';
import { useStore } from '@/stores/useStore';
import {
  createAlert,
  updateAlert,
  testAlert as testAlertApi,
} from '@/lib/api';
import type { Alert } from '@/lib/api';
import { EVENT_PROTOCOLS, EVENT_TYPES, formatEventType } from '@/lib/constants';
import { describeAlertConfig } from '@/lib/alerts';
import { formatRelativeTime, formatNumber } from '@/utils/formatters';
import clsx from 'clsx';

const alertTypeIcons: Record<string, React.ElementType> = {
  email: Mail,
  webhook: Globe,
  slack: MessageSquare,
  sms: Smartphone,
};

const alertTypeLabels: Record<string, string> = {
  email: 'Email',
  webhook: 'Webhook',
  slack: 'Slack',
  sms: 'SMS',
};

interface AlertConditions {
  protocol?: string;
  severity?: string[];
  event_type?: string;
}

interface AlertFormData {
  name: string;
  alert_type: string;
  enabled: boolean;
  config: Record<string, string>;
  conditions: AlertConditions;
}

const severityOptions = ['low', 'medium', 'high', 'critical'];

const configFieldsByType: Record<string, { key: string; label: string; placeholder: string; type?: string }[]> = {
  email: [
    { key: 'to_address', label: 'To Address', placeholder: 'admin@example.com' },
    { key: 'subject_prefix', label: 'Subject Prefix', placeholder: '[HoneyOS Alert]' },
  ],
  webhook: [
    { key: 'url', label: 'Webhook URL', placeholder: 'https://example.com/webhook' },
    { key: 'secret', label: 'Secret (optional)', placeholder: 'webhook-secret', type: 'password' },
  ],
  slack: [
    { key: 'webhook_url', label: 'Slack Webhook URL', placeholder: 'https://hooks.slack.com/services/...' },
    { key: 'channel', label: 'Channel', placeholder: '#security-alerts' },
  ],
  sms: [
    { key: 'phone_number', label: 'Phone Number', placeholder: '+1234567890' },
    { key: 'provider', label: 'Provider', placeholder: 'twilio' },
  ],
};

const EMPTY_FORM: AlertFormData = {
  name: '',
  alert_type: 'email',
  enabled: true,
  config: {},
  conditions: {},
};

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

  const [showAddModal, setShowAddModal] = useState(false);
  const [formData, setFormData] = useState<AlertFormData>(EMPTY_FORM);
  const [formError, setFormError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [testResult, setTestResult] = useState<{
    id: string;
    success: boolean;
    message: string;
  } | null>(null);
  const [togglingId, setTogglingId] = useState<string | null>(null);
  const [toggleError, setToggleError] = useState<{ id: string; message: string } | null>(null);
  const formId = useId();
  const fieldId = (name: string) => `${formId}-${name}`;

  useEffect(() => {
    fetchAlerts();
  }, [fetchAlerts]);

  const openModal = () => {
    setFormError(null);
    setShowAddModal(true);
  };

  const closeModal = () => {
    setShowAddModal(false);
    setFormError(null);
  };

  // Escape closes the modal.
  useEffect(() => {
    if (!showAddModal) return;
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setShowAddModal(false);
        setFormError(null);
      }
    };
    document.addEventListener('keydown', handleKey);
    return () => document.removeEventListener('keydown', handleKey);
  }, [showAddModal]);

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

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setFormError(null);
    try {
      const conditions: Record<string, unknown> = {};
      if (formData.conditions.protocol) conditions.protocol = formData.conditions.protocol;
      if (formData.conditions.severity && formData.conditions.severity.length > 0) conditions.severity = formData.conditions.severity;
      if (formData.conditions.event_type) conditions.event_type = formData.conditions.event_type;

      await createAlert({
        name: formData.name,
        alert_type: formData.alert_type,
        enabled: formData.enabled,
        config: formData.config,
        conditions,
      });
      await fetchAlerts();
      setShowAddModal(false);
      setFormData(EMPTY_FORM);
    } catch (err) {
      // Keep the modal and the user's input; say what went wrong.
      setFormError(err instanceof Error ? err.message : 'Failed to create alert');
    } finally {
      setSaving(false);
    }
  };

  const configFields = configFieldsByType[formData.alert_type] || [];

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
          disabled={readOnly}
          className="btn-primary flex items-center gap-2 text-sm disabled:opacity-40 disabled:cursor-not-allowed"
        >
          <Plus className="w-4 h-4" />
          Add Alert
        </button>
      </div>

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
            disabled={readOnly}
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
              alertTypeLabels[alert.alert_type] || alert.alert_type;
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
                          const hasConditions = Object.keys(cond).length > 0;
                          if (!hasConditions) {
                            return (
                              <span className="text-xs text-gray-600">
                                Matches: All events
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

      {/* Add alert modal */}
      {showAddModal && (
        <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-50 p-4">
          <div
            className="card max-w-lg w-full p-6 max-h-full overflow-y-auto"
            role="dialog"
            aria-modal="true"
            aria-labelledby={fieldId('title')}
          >
            <div className="flex items-center justify-between mb-6">
              <h2 id={fieldId('title')} className="text-lg font-bold text-gray-100">
                Add New Alert
              </h2>
              <button
                type="button"
                onClick={closeModal}
                aria-label="Close"
                className="text-gray-500 hover:text-gray-300 transition-colors"
              >
                <X className="w-5 h-5" aria-hidden="true" />
              </button>
            </div>

            <form onSubmit={handleSubmit} className="space-y-4">
              <div>
                <label htmlFor={fieldId('name')} className="label-text">Alert Name</label>
                <input
                  id={fieldId('name')}
                  autoFocus
                  type="text"
                  value={formData.name}
                  onChange={(e) =>
                    setFormData({ ...formData, name: e.target.value })
                  }
                  className="input-field w-full"
                  placeholder="Security Team Email"
                  required
                />
              </div>

              <div role="group" aria-labelledby={fieldId('type')}>
                <span id={fieldId('type')} className="label-text">Alert Type</span>
                <div className="grid grid-cols-4 gap-2">
                  {Object.entries(alertTypeLabels).map(([type, label]) => {
                    const TypeIcon = alertTypeIcons[type] || Bell;
                    return (
                      <button
                        key={type}
                        type="button"
                        onClick={() =>
                          setFormData({
                            ...formData,
                            alert_type: type,
                            config: {},
                          })
                        }
                        aria-pressed={formData.alert_type === type}
                        className={clsx(
                          'flex flex-col items-center gap-1.5 p-3 rounded-lg border text-sm transition-all',
                          formData.alert_type === type
                            ? 'border-amber-500/30 bg-amber-500/10 text-amber-400'
                            : 'border-[#2a2a3a] text-gray-500 hover:text-gray-300 hover:bg-[#1c1c28]'
                        )}
                      >
                        <TypeIcon className="w-5 h-5" />
                        {label}
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Dynamic config fields */}
              {configFields.map((field) => (
                <div key={field.key}>
                  <label htmlFor={fieldId(`config-${field.key}`)} className="label-text">{field.label}</label>
                  <input
                    id={fieldId(`config-${field.key}`)}
                    type={field.type || 'text'}
                    autoComplete="off"
                    value={(formData.config[field.key] as string) || ''}
                    onChange={(e) =>
                      setFormData({
                        ...formData,
                        config: {
                          ...formData.config,
                          [field.key]: e.target.value,
                        },
                      })
                    }
                    className="input-field w-full"
                    placeholder={field.placeholder}
                  />
                </div>
              ))}

              {/* Conditions */}
              <div className="border-t border-[#2a2a3a] pt-4">
                <p className="text-sm font-medium text-gray-300 mb-3">
                  Conditions
                  <span className="ml-2 text-xs text-gray-600 font-normal">
                    Leave defaults to match all events
                  </span>
                </p>

                <div className="space-y-3">
                  <div>
                    <label htmlFor={fieldId('protocol')} className="label-text">Protocol</label>
                    <select
                      id={fieldId('protocol')}
                      value={formData.conditions.protocol || ''}
                      onChange={(e) =>
                        setFormData({
                          ...formData,
                          conditions: { ...formData.conditions, protocol: e.target.value || undefined },
                        })
                      }
                      className="input-field w-full"
                    >
                      <option value="">All protocols</option>
                      {EVENT_PROTOCOLS.map((p) => (
                        <option key={p} value={p}>
                          {p.toUpperCase()}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div role="group" aria-labelledby={fieldId('severity')}>
                    <span id={fieldId('severity')} className="label-text">Severity</span>
                    <div className="flex flex-wrap gap-2">
                      {severityOptions.map((sev) => {
                        const selected = formData.conditions.severity?.includes(sev) ?? false;
                        return (
                          <button
                            key={sev}
                            type="button"
                            onClick={() => {
                              const current = formData.conditions.severity || [];
                              const next = selected
                                ? current.filter((s) => s !== sev)
                                : [...current, sev];
                              setFormData({
                                ...formData,
                                conditions: {
                                  ...formData.conditions,
                                  severity: next.length > 0 ? next : undefined,
                                },
                              });
                            }}
                            aria-pressed={selected}
                            className={clsx(
                              'px-3 py-1.5 rounded-md text-xs font-medium border transition-colors',
                              selected
                                ? 'border-amber-500/30 bg-amber-500/10 text-amber-400'
                                : 'border-[#2a2a3a] text-gray-500 hover:text-gray-300 hover:bg-[#1c1c28]'
                            )}
                          >
                            {sev}
                          </button>
                        );
                      })}
                    </div>
                    <p className="text-xs text-gray-600 mt-1">
                      {formData.conditions.severity?.length
                        ? `Matching: ${formData.conditions.severity.join(', ')}`
                        : 'Matching all severities'}
                    </p>
                  </div>

                  <div>
                    <label htmlFor={fieldId('event-type')} className="label-text">Event Type</label>
                    <select
                      id={fieldId('event-type')}
                      value={formData.conditions.event_type || ''}
                      onChange={(e) =>
                        setFormData({
                          ...formData,
                          conditions: { ...formData.conditions, event_type: e.target.value || undefined },
                        })
                      }
                      className="input-field w-full"
                    >
                      <option value="">All events</option>
                      {EVENT_TYPES.map((et) => (
                        <option key={et} value={et}>
                          {formatEventType(et)}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-3">
                <label className="relative inline-flex items-center cursor-pointer">
                  <input
                    id={fieldId('enabled')}
                    type="checkbox"
                    checked={formData.enabled}
                    onChange={(e) =>
                      setFormData({ ...formData, enabled: e.target.checked })
                    }
                    className="sr-only peer"
                  />
                  <div className="w-9 h-5 bg-gray-700 rounded-full peer peer-checked:bg-amber-500 transition-colors after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:after:translate-x-full" />
                </label>
                <label htmlFor={fieldId('enabled')} className="text-sm text-gray-300 cursor-pointer">
                  Enable immediately
                </label>
              </div>

              {formError && (
                <p role="alert" className="text-sm text-red-400 bg-red-500/10 border border-red-500/20 rounded-lg px-3 py-2">
                  {formError}
                </p>
              )}

              <div className="flex items-center gap-3 pt-2">
                <button
                  type="submit"
                  disabled={readOnly || saving}
                  className="btn-primary flex items-center gap-2 text-sm disabled:opacity-50"
                >
                  {saving ? 'Creating...' : 'Create Alert'}
                </button>
                <button
                  type="button"
                  onClick={closeModal}
                  className="btn-secondary text-sm"
                >
                  Cancel
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}

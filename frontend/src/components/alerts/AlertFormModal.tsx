'use client';

import React, { useId, useState } from 'react';
import { Bell, Mail, Globe, MessageSquare, Smartphone, Radio, Users } from 'lucide-react';
import { createAlert, updateAlert } from '@/lib/api';
import type { Alert, AlertChannels } from '@/lib/api';
import { EVENT_PROTOCOLS, EVENT_TYPES, formatEventType } from '@/lib/constants';
import {
  AlertFormError,
  BUILTIN_NOTIFICATION_LABELS,
  CHANNEL_LABELS,
  configToForm,
  fieldKind,
  fieldMeta,
  formToConfig,
  isMasked,
  type FormValues,
} from '@/lib/alertForm';
import Modal from '@/components/ui/Modal';
import clsx from 'clsx';

export const alertTypeIcons: Record<string, React.ElementType> = {
  email: Mail,
  webhook: Globe,
  slack: MessageSquare,
  sms: Smartphone,
  ntfy: Radio,
  teams: Users,
  discord: MessageSquare,
  pushover: Smartphone,
};

const severityOptions = ['low', 'medium', 'high', 'critical'];

interface AlertConditions {
  protocol?: string;
  severity?: string[];
  event_type?: string;
  builtin_notifications?: boolean;
  [key: string]: unknown;
}

// ---------------------------------------------------------------------------
// Create / edit form
// ---------------------------------------------------------------------------

export default function AlertFormModal({
  channels,
  alert,
  readOnly,
  onClose,
  onSaved,
}: {
  channels: AlertChannels;
  alert: Alert | null;
  readOnly: boolean;
  onClose: () => void;
  onSaved: () => void | Promise<void>;
}) {
  const initialType = alert?.alert_type ?? channels.types[0]?.type ?? 'email';
  const initialConditions = (alert?.conditions ?? {}) as AlertConditions;
  const [name, setName] = useState(alert?.name ?? '');
  const [alertType, setAlertType] = useState(initialType);
  const [enabled, setEnabled] = useState(alert?.enabled ?? true);
  const [values, setValues] = useState<FormValues>(() =>
    configToForm(alert?.config, channels.types.find((t) => t.type === initialType))
  );
  const [conditions, setConditions] = useState<AlertConditions>(initialConditions);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const formId = useId();
  const fieldId = (n: string) => `${formId}-${n}`;

  const channel = channels.types.find((t) => t.type === alertType);
  // Masked values only belong to the alert's saved type.
  const original = alert && alert.alert_type === alertType ? alert.config : null;
  const builtinOn = conditions.builtin_notifications !== false;

  const selectType = (type: string) => {
    setAlertType(type);
    setValues(
      configToForm(
        alert && alert.alert_type === type ? alert.config : null,
        channels.types.find((t) => t.type === type)
      )
    );
  };

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!channel) return;
    setError(null);
    let config: Record<string, unknown>;
    try {
      config = formToConfig(values, channel, original);
    } catch (err) {
      setError(err instanceof AlertFormError ? err.message : 'Invalid configuration');
      return;
    }
    const cond: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(conditions)) {
      if (k === 'builtin_notifications') continue;
      if (v === undefined || v === '' || (Array.isArray(v) && v.length === 0)) continue;
      cond[k] = v;
    }
    if (!builtinOn) cond.builtin_notifications = false;

    setSaving(true);
    try {
      const payload = { name, alert_type: alertType, enabled, config, conditions: cond };
      if (alert) {
        await updateAlert(alert.id, payload);
      } else {
        await createAlert(payload);
      }
      await onSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save alert');
      setSaving(false);
    }
  };

  const fields = channel ? [...channel.required, ...channel.optional] : [];

  return (
    <Modal title={alert ? 'Edit Alert' : 'Add New Alert'} onClose={onClose}>
      <form onSubmit={submit} className="space-y-4">
        <div>
          <label htmlFor={fieldId('name')} className="label-text">Alert Name</label>
          <input
            id={fieldId('name')}
            autoFocus
            type="text"
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="input-field w-full"
            placeholder="Security Team Email"
            required
          />
        </div>

        <div role="group" aria-labelledby={fieldId('type')}>
          <span id={fieldId('type')} className="label-text">Channel</span>
          <div className="grid grid-cols-4 gap-2">
            {channels.types.map(({ type }) => {
              const TypeIcon = alertTypeIcons[type] || Bell;
              return (
                <button
                  key={type}
                  type="button"
                  onClick={() => selectType(type)}
                  aria-pressed={alertType === type}
                  className={clsx(
                    'flex flex-col items-center gap-1.5 p-3 rounded-lg border text-sm transition-all',
                    alertType === type
                      ? 'border-amber-500/30 bg-amber-500/10 text-amber-400'
                      : 'border-[#2a2a3a] text-gray-500 hover:text-gray-300 hover:bg-[#1c1c28]'
                  )}
                >
                  <TypeIcon className="w-5 h-5" aria-hidden="true" />
                  {CHANNEL_LABELS[type] ?? type}
                </button>
              );
            })}
          </div>
        </div>

        {fields.map((key) => {
          const meta = fieldMeta(key);
          const kind = fieldKind(key, channel);
          const id = fieldId(`config-${key}`);
          const required = channel?.required.includes(key) ?? false;
          const saved = original?.[key];
          const masked = isMasked(saved);
          if (kind === 'bool') {
            return (
              <label key={key} htmlFor={id} className="flex items-center gap-2 text-sm text-gray-300">
                <input
                  id={id}
                  type="checkbox"
                  checked={Boolean(values[key])}
                  onChange={(e) => setValues({ ...values, [key]: e.target.checked })}
                  className="accent-amber-500"
                />
                {meta.label}
              </label>
            );
          }
          return (
            <div key={key}>
              <label htmlFor={id} className="label-text">
                {meta.label}
                {!required && <span className="ml-1 text-gray-600 font-normal">(optional)</span>}
              </label>
              <input
                id={id}
                type={kind === 'secret' ? 'password' : 'text'}
                inputMode={kind === 'number' ? 'numeric' : undefined}
                autoComplete="off"
                value={String(values[key] ?? '')}
                onChange={(e) => setValues({ ...values, [key]: e.target.value })}
                className="input-field w-full"
                placeholder={masked ? `${saved} (saved; leave blank to keep)` : meta.placeholder}
                aria-describedby={meta.help || masked ? `${id}-help` : undefined}
              />
              {(meta.help || masked) && (
                <p id={`${id}-help`} className="text-xs text-gray-600 mt-1">
                  {masked ? 'Saved value hidden. Leave blank to keep it.' : meta.help}
                </p>
              )}
            </div>
          );
        })}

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
                value={conditions.protocol || ''}
                onChange={(e) => setConditions({ ...conditions, protocol: e.target.value || undefined })}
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
                  const current = Array.isArray(conditions.severity) ? conditions.severity : [];
                  const selected = current.includes(sev);
                  return (
                    <button
                      key={sev}
                      type="button"
                      onClick={() => {
                        const next = selected ? current.filter((x) => x !== sev) : [...current, sev];
                        setConditions({ ...conditions, severity: next.length > 0 ? next : undefined });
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
            </div>

            <div>
              <label htmlFor={fieldId('event-type')} className="label-text">Event Type</label>
              <select
                id={fieldId('event-type')}
                value={conditions.event_type || ''}
                onChange={(e) => setConditions({ ...conditions, event_type: e.target.value || undefined })}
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

            {channels.builtin_notifications.length > 0 && (
              <label htmlFor={fieldId('builtin')} className="flex items-start gap-2 text-sm text-gray-300">
                <input
                  id={fieldId('builtin')}
                  type="checkbox"
                  checked={builtinOn}
                  onChange={(e) =>
                    setConditions({ ...conditions, builtin_notifications: e.target.checked ? undefined : false })
                  }
                  className="accent-amber-500 mt-0.5"
                />
                <span>
                  Also send built-in notifications
                  <span className="block text-xs text-gray-600">
                    When{' '}
                    {channels.builtin_notifications
                      .map((n) => BUILTIN_NOTIFICATION_LABELS[n] ?? formatEventType(n))
                      .join(', ')}
                    .
                  </span>
                </span>
              </label>
            )}
          </div>
        </div>

        <label htmlFor={fieldId('enabled')} className="flex items-center gap-2 text-sm text-gray-300">
          <input
            id={fieldId('enabled')}
            type="checkbox"
            checked={enabled}
            onChange={(e) => setEnabled(e.target.checked)}
            className="accent-amber-500"
          />
          Enabled
        </label>

        {error && (
          <p role="alert" className="text-sm text-red-400 bg-red-500/10 border border-red-500/20 rounded-lg px-3 py-2">
            {error}
          </p>
        )}

        <div className="flex items-center gap-3 pt-2">
          <button
            type="submit"
            disabled={readOnly || saving || !channel}
            className="btn-primary flex items-center gap-2 text-sm disabled:opacity-50"
          >
            {saving ? 'Saving...' : alert ? 'Save Changes' : 'Create Alert'}
          </button>
          <button type="button" onClick={onClose} className="btn-secondary text-sm">
            Cancel
          </button>
        </div>
      </form>
    </Modal>
  );
}

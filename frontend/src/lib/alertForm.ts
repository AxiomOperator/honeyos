/**
 * Turning alert channel configs into form values and back.
 *
 * The backend masks secrets in every config it returns (a "•" run in place
 * of the value, or in place of a webhook URL's path). Sending a masked value
 * back keeps the stored secret, so a field the user leaves blank must be
 * sent exactly as it came. merge_config on the backend replaces the whole
 * config with what is sent, so every field is sent, changed or not.
 */
import type { AlertChannelType } from '@/lib/api';

export type FieldKind = 'text' | 'secret' | 'list' | 'bool' | 'number' | 'json';

export interface FieldMeta {
  label: string;
  placeholder?: string;
  kind?: FieldKind;
  help?: string;
}

export const FIELD_META: Record<string, FieldMeta> = {
  to_addresses: { label: 'To addresses', placeholder: 'admin@example.com, soc@example.com', kind: 'list', help: 'Comma-separated' },
  subject_prefix: { label: 'Subject prefix', placeholder: '[Honeypot]' },
  smtp_host: { label: 'SMTP host', placeholder: 'Uses SMTP_HOST from .env when blank' },
  smtp_port: { label: 'SMTP port', placeholder: '587', kind: 'number' },
  smtp_username: { label: 'SMTP username' },
  smtp_password: { label: 'SMTP password' },
  smtp_use_tls: { label: 'Use STARTTLS', kind: 'bool' },
  from_address: { label: 'From address', placeholder: 'honeyos@example.com' },
  url: { label: 'Webhook URL', placeholder: 'https://example.com/webhook' },
  headers: { label: 'Headers (JSON)', placeholder: '{"Authorization": "Bearer ..."}', kind: 'json' },
  webhook_url: { label: 'Webhook URL', placeholder: 'https://...' },
  topic: { label: 'Topic', placeholder: 'a-long-unguessable-topic', help: 'Anyone who knows the topic can read it: make it hard to guess.' },
  server: { label: 'Server', placeholder: 'https://ntfy.sh' },
  token: { label: 'Access token' },
  priority: { label: 'Priority', placeholder: 'Follows severity when blank', kind: 'number' },
  username: { label: 'Bot username', placeholder: 'HoneyOS' },
  user_key: { label: 'User key' },
  app_token: { label: 'Application token' },
  device: { label: 'Device', placeholder: 'All devices when blank' },
  sound: { label: 'Sound' },
};

export const CHANNEL_LABELS: Record<string, string> = {
  email: 'Email',
  webhook: 'Webhook',
  slack: 'Slack',
  ntfy: 'ntfy',
  teams: 'Teams',
  discord: 'Discord',
  pushover: 'Pushover',
  sms: 'SMS',
};

export const BUILTIN_NOTIFICATION_LABELS: Record<string, string> = {
  internal_contact: 'a device on your network touches a honeypot',
  incident_opened: 'an incident opens',
  incident_escalated: 'an incident escalates',
};

/** The backend's mask character; any string containing it is a masked secret. */
export const MASK_CHAR = '•';

export function isMasked(value: unknown): value is string {
  return typeof value === 'string' && value.includes(MASK_CHAR);
}

export function fieldMeta(key: string): FieldMeta {
  return FIELD_META[key] ?? { label: key.replaceAll('_', ' ') };
}

/** How a field is edited: secrets are password inputs whatever their meta says. */
export function fieldKind(key: string, channel: AlertChannelType | undefined): FieldKind {
  if (channel?.secret_fields.includes(key)) return 'secret';
  return FIELD_META[key]?.kind ?? 'text';
}

export type FormValues = Record<string, string | boolean>;

/**
 * Form values for an existing config. Masked values become '' (the input
 * shows a "saved" placeholder instead); formToConfig puts them back.
 */
export function configToForm(config: Record<string, unknown> | null | undefined, channel: AlertChannelType | undefined): FormValues {
  const out: FormValues = {};
  const keys = channel ? [...channel.required, ...channel.optional] : Object.keys(config ?? {});
  for (const key of keys) {
    const value = config?.[key];
    const kind = fieldKind(key, channel);
    if (kind === 'bool') {
      out[key] = value === undefined ? true : Boolean(value);
    } else if (value === undefined || value === null) {
      out[key] = '';
    } else if (kind === 'json') {
      out[key] = JSON.stringify(value);
    } else if (kind === 'list' && Array.isArray(value)) {
      out[key] = value.join(', ');
    } else if (isMasked(value)) {
      out[key] = '';
    } else {
      out[key] = String(value);
    }
  }
  return out;
}

export class AlertFormError extends Error {}

/**
 * Build the config to send. `original` is the config the backend returned
 * (masked); a blank field whose original was masked sends the mask back so
 * the stored secret is kept.
 */
export function formToConfig(
  values: FormValues,
  channel: AlertChannelType,
  original: Record<string, unknown> | null = null
): Record<string, unknown> {
  const config: Record<string, unknown> = {};
  for (const key of [...channel.required, ...channel.optional]) {
    const kind = fieldKind(key, channel);
    const raw = values[key];
    const before = original?.[key];

    if (kind === 'bool') {
      config[key] = Boolean(raw);
      continue;
    }
    const value = typeof raw === 'string' ? raw.trim() : '';
    if (value === '') {
      if (isMasked(before)) {
        config[key] = before;
      } else if (kind === 'json' && before && typeof before === 'object') {
        config[key] = before;
      } else if (channel.required.includes(key)) {
        throw new AlertFormError(`${fieldMeta(key).label} is required`);
      }
      continue;
    }
    if (kind === 'list') {
      config[key] = value.split(',').map((v) => v.trim()).filter(Boolean);
    } else if (kind === 'number') {
      const n = Number(value);
      if (!Number.isFinite(n)) throw new AlertFormError(`${fieldMeta(key).label} must be a number`);
      config[key] = n;
    } else if (kind === 'json') {
      try {
        const parsed: unknown = JSON.parse(value);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error();
        config[key] = parsed;
      } catch {
        throw new AlertFormError(`${fieldMeta(key).label} must be a JSON object`);
      }
    } else {
      config[key] = value;
    }
  }
  return config;
}

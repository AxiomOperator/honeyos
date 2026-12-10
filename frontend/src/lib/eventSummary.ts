/**
 * Readable, plain-text descriptions of event details.
 *
 * Every string here comes from attacker-controlled data, so it is returned
 * as text (with control characters made visible) for React to render as a
 * text node. Never hand these to an HTML sink.
 */
import type { Event } from '@/lib/api';
import { revealControlChars, truncateText } from '@/utils/formatters';

type Details = Record<string, unknown>;

/** A details value as display text ('' for missing). */
export function text(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') return revealControlChars(value, { multiline: false });
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  try {
    return revealControlChars(JSON.stringify(value), { multiline: false });
  } catch {
    return '';
  }
}

/** A list value (array of anything) as display strings. */
export function list(value: unknown): string[] {
  return Array.isArray(value) ? value.map(text) : [];
}

function details(event: Pick<Event, 'details'>): Details {
  return event.details && typeof event.details === 'object' ? event.details : {};
}

/** RDP NLA (CredSSP) logins carry a crackable NTLM hash. */
export function isNlaAuth(event: Pick<Event, 'event_type' | 'details'>): boolean {
  const d = details(event);
  return event.event_type === 'authentication' && typeof d.ntlm_hash === 'string' && d.ntlm_hash !== '';
}

/** A hit on a planted breadcrumb (honeytoken). */
export function isBreadcrumbHit(event: Pick<Event, 'details'>): boolean {
  const d = details(event);
  return d.honeytoken === true || typeof d.breadcrumb_id === 'string';
}

function portList(ports: unknown, max = 12): string {
  const all = list(ports);
  if (all.length <= max) return all.join(', ');
  return `${all.slice(0, max).join(', ')} … (+${all.length - max})`;
}

/** One line describing the event, for tables and timelines. */
export function summarizeEvent(event: Pick<Event, 'event_type' | 'details'>, maxLength = 80): string {
  const d = details(event);
  let out: string;
  switch (event.event_type) {
    case 'tripwire': {
      const service = text(d.service);
      const port = text(d.port);
      const transport = text(d.transport) || 'tcp';
      const first = text(d.first_bytes_text);
      out = `Tripwire on ${port}/${transport}${service ? ` (${service})` : ''}`;
      if (d.bytes !== undefined) out += `, ${text(d.bytes)} bytes`;
      if (first) out += `: "${first}"`;
      break;
    }
    case 'port_scan': {
      const count = text(d.port_count) || String(list(d.ports).length);
      const window = text(d.window_seconds);
      out = `Scanned ${count} ports${window ? ` in ${window}s` : ''}: ${portList(d.ports, 8)}`;
      break;
    }
    case 'icmp_probe': {
      const type = text(d.icmp_type) || 'probe';
      const target = text(d.target);
      out = `ICMP ${type}${target ? ` to ${target}` : ''}`;
      break;
    }
    case 'ping_sweep': {
      const method = text(d.method).toUpperCase() || 'Ping';
      const count = text(d.target_count) || String(list(d.targets).length);
      const window = text(d.window_seconds);
      out = `${method} sweep of ${count} hosts${window ? ` in ${window}s` : ''}`;
      break;
    }
    case 'global_connection_limit':
      out = text(d.message) || `Global connection limit (${text(d.limit)}) reached`;
      break;
    default: {
      if (isBreadcrumbHit(event)) {
        out = `Breadcrumb "${text(d.breadcrumb_label)}" used`;
        if (d.username) out += ` as ${text(d.username)}`;
      } else if (isNlaAuth(event)) {
        const domain = text(d.domain);
        const user = text(d.username);
        out = `NLA login ${domain ? `${domain}\\` : ''}${user} (NTLM hash captured)`;
      } else if (event.event_type === 'authentication' && (d.username !== undefined || d.password !== undefined)) {
        out = `${text(d.username)} / ${text(d.password)}`;
        if (d.accepted === true) out += ' (accepted)';
      } else if (event.event_type === 'command' && d.command !== undefined) {
        out = text(d.command);
      } else if (Object.keys(d).length === 0) {
        out = '';
      } else {
        out = text(d);
      }
    }
  }
  return truncateText(out, maxLength);
}

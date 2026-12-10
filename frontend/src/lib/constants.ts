/**
 * Values the backend actually emits, shared by every page that filters on
 * them. Keep in step with the `event_type` strings in
 * backend/services/protocols/*.py and backend/api/webhooks.py.
 */

export const EVENT_TYPES = [
  'connection',
  'authentication',
  'command',
  'http_request',
  'query',
  'file_operation',
  'directory_listing',
  'share_access',
  'dns_query',
  'dns_zone_transfer',
  'canarytoken_triggered',
  'ftp_bounce_attempt',
  'tripwire',
  'port_scan',
  'icmp_probe',
  'ping_sweep',
  'global_connection_limit',
] as const;

export const PROTOCOLS = [
  'ssh',
  'http',
  'https',
  'telnet',
  'ftp',
  'mysql',
  'postgresql',
  'smb',
  'rdp',
  'dns',
] as const;

/**
 * Protocols that appear on events: the honeypots, canary-token triggers,
 * tripwire listeners, the scan detector and the ICMP sensor.
 */
export const EVENT_PROTOCOLS = [...PROTOCOLS, 'canary', 'tripwire', 'scan', 'icmp'] as const;

export const INCIDENT_STATUSES = ['open', 'acknowledged', 'closed'] as const;

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;

/** "dns_zone_transfer" -> "dns zone transfer" */
export function formatEventType(eventType: string): string {
  return eventType.replaceAll('_', ' ');
}

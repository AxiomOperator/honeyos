'use client';

import React from 'react';
import type { Event } from '@/lib/api';
import CopyButton from '@/components/ui/CopyButton';
import { isBreadcrumbHit, isNlaAuth, list, text } from '@/lib/eventSummary';
import { revealControlChars } from '@/utils/formatters';

/**
 * Type-aware view of an event's details. Every value is attacker-controlled
 * and is rendered as a React text node only (control characters escaped).
 */
export default function EventDetailView({ event }: { event: Pick<Event, 'event_type' | 'details'> }) {
  const d = (event.details && typeof event.details === 'object' ? event.details : {}) as Record<string, unknown>;

  const fields: Array<[string, React.ReactNode]> = [];
  const add = (label: string, value: unknown) => {
    const v = text(value);
    if (v !== '') fields.push([label, v]);
  };

  switch (event.event_type) {
    case 'tripwire':
      add('Port', d.port);
      add('Transport', d.transport);
      add('Service', d.service);
      add('Bytes received', d.bytes);
      add('SNMP community', d.snmp_community);
      break;
    case 'port_scan':
      add('Ports touched', d.port_count);
      add('Window', d.window_seconds !== undefined ? `${text(d.window_seconds)}s` : undefined);
      add('Listeners', list(d.protocols).join(', '));
      add('First seen', d.first_seen);
      add('Last seen', d.last_seen);
      break;
    case 'icmp_probe':
      add('ICMP type', d.icmp_type);
      add('Target', d.target);
      add('TTL', d.ttl);
      add('Payload bytes', d.payload_bytes);
      break;
    case 'ping_sweep':
      add('Method', d.method);
      add('Hosts probed', d.target_count);
      add('Window', d.window_seconds !== undefined ? `${text(d.window_seconds)}s` : undefined);
      add('Source MAC', d.source_mac);
      break;
    case 'global_connection_limit':
      add('Limit', d.limit);
      add('Message', d.message);
      break;
    default:
      if (isNlaAuth(event)) {
        add('Username', d.username);
        add('Domain', d.domain);
        add('Workstation', d.workstation);
        add('NTLM version', d.ntlm_version);
        add('Method', d.auth_method);
      } else if (isBreadcrumbHit(event)) {
        add('Breadcrumb', d.breadcrumb_label);
        add('Breadcrumb type', d.breadcrumb_type);
        add('Username', d.username);
      }
  }

  const scanPorts = event.event_type === 'port_scan' ? list(d.ports) : [];
  const sweepTargets = event.event_type === 'ping_sweep' ? list(d.targets) : [];
  const firstText = event.event_type === 'tripwire' ? text(d.first_bytes_text) : '';
  const firstHex = event.event_type === 'tripwire' ? text(d.first_bytes_hex) : '';
  const ntlmHash = isNlaAuth(event) ? revealControlChars(String(d.ntlm_hash), { multiline: false }) : '';

  return (
    <div className="space-y-4">
      {fields.length > 0 && (
        <dl className="grid grid-cols-2 gap-x-4 gap-y-2">
          {fields.map(([label, value]) => (
            <div key={label} className="min-w-0">
              <dt className="text-xs font-medium text-gray-500 uppercase tracking-wider">{label}</dt>
              <dd className="text-sm text-gray-300 font-mono break-all">{value}</dd>
            </div>
          ))}
        </dl>
      )}

      {scanPorts.length > 0 && (
        <div>
          <span className="text-xs font-medium text-gray-500 uppercase tracking-wider">Ports</span>
          <ul className="mt-1 flex flex-wrap gap-1.5" aria-label="Scanned ports">
            {scanPorts.map((p, i) => (
              <li key={`${p}-${i}`} className="px-2 py-0.5 rounded-sm text-xs font-mono bg-[#1c1c28] text-gray-300 border border-[#2a2a3a]">
                {p}
              </li>
            ))}
          </ul>
        </div>
      )}

      {sweepTargets.length > 0 && (
        <div>
          <span className="text-xs font-medium text-gray-500 uppercase tracking-wider">Targets</span>
          <p className="mt-1 text-sm font-mono text-gray-300 break-all">{sweepTargets.join(', ')}</p>
        </div>
      )}

      {(firstText || firstHex) && (
        <div>
          <span className="text-xs font-medium text-gray-500 uppercase tracking-wider">First bytes</span>
          {firstText && (
            <pre className="mt-1 text-sm font-mono text-gray-300 bg-[#0a0a0f] rounded-lg p-3 overflow-auto max-h-32 whitespace-pre-wrap break-all">
              {firstText}
            </pre>
          )}
          {firstHex && (
            <pre className="mt-1 text-xs font-mono text-gray-500 bg-[#0a0a0f] rounded-lg p-3 overflow-auto max-h-32 whitespace-pre-wrap break-all">
              {firstHex}
            </pre>
          )}
        </div>
      )}

      {ntlmHash && (
        <div>
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium text-gray-500 uppercase tracking-wider">NTLM hash</span>
            <CopyButton text={ntlmHash} label="Copy hash" />
          </div>
          <code
            className="mt-1 block text-xs font-mono text-amber-300 bg-[#0a0a0f] border border-[#2a2a3a] rounded-lg p-3 break-all select-all"
            data-testid="ntlm-hash"
          >
            {ntlmHash}
          </code>
        </div>
      )}

      {Object.keys(d).length > 0 && (
        <details className="group">
          <summary className="text-xs font-medium text-gray-500 uppercase tracking-wider cursor-pointer hover:text-gray-300">
            Raw details
          </summary>
          <pre className="mt-1 text-sm font-mono text-gray-400 bg-[#0a0a0f] rounded-lg p-3 overflow-auto max-h-48">
            {revealControlChars(JSON.stringify(d, null, 2))}
          </pre>
        </details>
      )}
    </div>
  );
}

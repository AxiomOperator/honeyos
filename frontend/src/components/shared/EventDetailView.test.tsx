import { render, screen } from '@testing-library/react';
import { describe, it, expect } from 'vitest';
import EventDetailView from './EventDetailView';
import { summarizeEvent } from '@/lib/eventSummary';

const ESC = String.fromCharCode(0x1b);
const RLO = String.fromCodePoint(0x202e);

describe('EventDetailView', () => {
  it('shows tripwire first bytes as text, not markup, with control characters visible', () => {
    const payload = `<img src=x onerror=alert(1)><script>alert(2)</script>${ESC}[31m${RLO}txt`;
    const { container } = render(
      <EventDetailView
        event={{
          event_type: 'tripwire',
          details: { port: 9200, transport: 'tcp', service: 'elasticsearch', bytes: 64, first_bytes_text: payload, first_bytes_hex: '3c696d67' },
        }}
      />
    );
    expect(container.querySelector('img')).toBeNull();
    expect(container.querySelector('script')).toBeNull();
    expect(screen.getAllByText(/<img src=x onerror=alert\(1\)><script>/).length).toBeGreaterThan(0);
    expect(container.textContent).toContain('\\x1b[31m');
    expect(container.textContent).toContain('U+202E');
    expect(container.textContent).not.toContain(ESC);
    expect(container.textContent).not.toContain(RLO);
    expect(screen.getByText('elasticsearch')).toBeInTheDocument();
  });

  it('lists port-scan ports', () => {
    render(
      <EventDetailView
        event={{ event_type: 'port_scan', details: { ports: [22, 80, 443], port_count: 3, window_seconds: 10, protocols: ['ssh', 'http'] } }}
      />
    );
    const list = screen.getByRole('list', { name: 'Scanned ports' });
    expect(list).toHaveTextContent('22');
    expect(list).toHaveTextContent('443');
  });

  it('shows an NLA hash in a copyable monospace field', () => {
    render(
      <EventDetailView
        event={{
          event_type: 'authentication',
          details: { username: 'admin', domain: 'CORP', ntlm_hash: 'admin::CORP:1122:abcd:0101', auth_method: 'CredSSP' },
        }}
      />
    );
    expect(screen.getByTestId('ntlm-hash')).toHaveTextContent('admin::CORP:1122:abcd:0101');
    expect(screen.getByTestId('ntlm-hash').tagName).toBe('CODE');
    expect(screen.getByRole('button', { name: /copy hash/i })).toBeInTheDocument();
  });
});

describe('summarizeEvent', () => {
  it('describes the new event types on one line', () => {
    expect(summarizeEvent({ event_type: 'port_scan', details: { ports: [22, 80], port_count: 2, window_seconds: 5 } }))
      .toBe('Scanned 2 ports in 5s: 22, 80');
    expect(summarizeEvent({ event_type: 'icmp_probe', details: { icmp_type: 'echo', target: '10.0.0.5' } }))
      .toBe('ICMP echo to 10.0.0.5');
    expect(summarizeEvent({ event_type: 'ping_sweep', details: { method: 'arp', target_count: 40, window_seconds: 30 } }))
      .toBe('ARP sweep of 40 hosts in 30s');
    expect(summarizeEvent({ event_type: 'global_connection_limit', details: { limit: 500, message: 'Limit reached' } }))
      .toBe('Limit reached');
  });

  it('escapes control characters in attacker text', () => {
    const out = summarizeEvent({ event_type: 'tripwire', details: { port: 23, first_bytes_text: `hi${ESC}[2J` } });
    expect(out).toContain('\\x1b[2J');
    expect(out).not.toContain(ESC);
  });
});

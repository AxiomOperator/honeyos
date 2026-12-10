'use client';

import React, { useCallback, useEffect, useId, useState } from 'react';
import { CheckCircle, Send, Share2, XCircle } from 'lucide-react';
import { useStore } from '@/stores/useStore';
import { getIntegrations, testForwarding, updateForwarding } from '@/lib/api';
import type {
  ForwardingTestResult,
  ForwardingUpdate,
  ForwardingView,
  HttpForwardConfig,
  SyslogConfig,
} from '@/lib/api';
import { isMasked } from '@/lib/alertForm';
import { formatNumber, formatRelativeTime } from '@/utils/formatters';

interface Draft {
  syslog: SyslogConfig;
  http: { enabled: boolean; url: string; headers: string; verify_tls: boolean };
}

function toDraft(view: ForwardingView): Draft {
  const http: Partial<HttpForwardConfig> = view.config.http ?? {};
  const sys: Partial<SyslogConfig> = view.config.syslog ?? {};
  return {
    syslog: {
      enabled: Boolean(sys.enabled),
      host: sys.host ?? '',
      port: sys.port ?? 514,
      protocol: sys.protocol ?? 'udp',
      format: sys.format ?? 'rfc5424',
      facility: sys.facility ?? 'local0',
      tls_verify: sys.tls_verify ?? true,
      ca_cert: sys.ca_cert ?? '',
    },
    http: {
      enabled: Boolean(http.enabled),
      // A masked URL is shown as a placeholder; blank keeps it.
      url: isMasked(http.url) ? '' : http.url ?? '',
      headers: http.headers && Object.keys(http.headers).length > 0 ? JSON.stringify(http.headers) : '',
      verify_tls: http.verify_tls ?? true,
    },
  };
}

/** The update to send: a blank URL or headers field keeps what is stored. */
export function draftToUpdate(draft: Draft): ForwardingUpdate {
  const http: Partial<HttpForwardConfig> = {
    enabled: draft.http.enabled,
    verify_tls: draft.http.verify_tls,
  };
  if (draft.http.url.trim()) http.url = draft.http.url.trim();
  if (draft.http.headers.trim()) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(draft.http.headers);
    } catch {
      throw new Error('Headers must be a JSON object');
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Headers must be a JSON object');
    }
    http.headers = parsed as Record<string, string>;
  }
  return {
    syslog: { ...draft.syslog, port: Number(draft.syslog.port) },
    http,
  };
}

export default function IntegrationsSection() {
  const readOnly = useStore((s) => s.readOnly);
  const [view, setView] = useState<ForwardingView | null>(null);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [saveMsg, setSaveMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [testing, setTesting] = useState<string | null>(null);
  const [testResults, setTestResults] = useState<Record<string, ForwardingTestResult>>({});
  const id = useId();
  const f = (n: string) => `${id}-${n}`;

  const load = useCallback(async () => {
    try {
      const data = await getIntegrations();
      setView(data.forwarding);
      setDraft(toDraft(data.forwarding));
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load integrations');
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!draft) return;
    setSaving(true);
    setSaveMsg(null);
    try {
      const updated = await updateForwarding(draftToUpdate(draft));
      setView(updated);
      setDraft(toDraft(updated));
      setSaveMsg({ ok: true, text: 'Saved. Forwarding uses these settings now.' });
    } catch (err) {
      setSaveMsg({ ok: false, text: err instanceof Error ? err.message : 'Failed to save' });
    } finally {
      setSaving(false);
    }
  };

  const test = async (output: 'syslog' | 'http') => {
    if (!draft) return;
    setTesting(output);
    try {
      // Test the output as filled in, even before it is switched on.
      const update = draftToUpdate(draft);
      update[output] = { ...update[output], enabled: true };
      const res = await testForwarding(output, update);
      setTestResults((prev) => ({ ...prev, ...res.results }));
    } catch (err) {
      setTestResults((prev) => ({
        ...prev,
        [output]: { ok: false, error: err instanceof Error ? err.message : 'Test failed' },
      }));
    } finally {
      setTesting(null);
    }
  };

  const setSyslog = (patch: Partial<SyslogConfig>) =>
    setDraft((d) => (d ? { ...d, syslog: { ...d.syslog, ...patch } } : d));
  const setHttp = (patch: Partial<Draft['http']>) =>
    setDraft((d) => (d ? { ...d, http: { ...d.http, ...patch } } : d));

  const maskedUrl = view && isMasked(view.config.http?.url) ? view.config.http.url : '';

  return (
    <div className="card p-5 space-y-5">
      <div>
        <h3 className="text-sm font-semibold text-gray-200 flex items-center gap-2">
          <Share2 className="w-4 h-4 text-amber-500" aria-hidden="true" />
          Event Forwarding
        </h3>
        <p className="text-xs text-gray-500 mt-1">
          Send every event to a SIEM over syslog (RFC 5424 or CEF) or as JSON to an HTTP endpoint.
          {view && !view.saved_in_dashboard && ' Currently using values from .env; saving here overrides them.'}
        </p>
      </div>

      {error && <p role="alert" className="text-sm text-red-400">{error}</p>}
      {!draft || !view ? (
        !error && <p className="text-sm text-gray-500">Loading…</p>
      ) : (
        <form onSubmit={save} className="space-y-5">
          <fieldset className="space-y-3 p-4 rounded-lg border border-[#2a2a3a]" disabled={readOnly}>
            <legend className="px-1 text-sm font-medium text-gray-300">Syslog</legend>
            <label htmlFor={f('sys-en')} className="flex items-center gap-2 text-sm text-gray-300">
              <input
                id={f('sys-en')}
                type="checkbox"
                checked={draft.syslog.enabled}
                onChange={(e) => setSyslog({ enabled: e.target.checked })}
                className="accent-amber-500"
              />
              Enabled
            </label>
            <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
              <div className="sm:col-span-2">
                <label htmlFor={f('sys-host')} className="label-text">Host</label>
                <input id={f('sys-host')} type="text" value={draft.syslog.host ?? ''} onChange={(e) => setSyslog({ host: e.target.value })} className="input-field w-full font-mono" placeholder="siem.example.lan" />
              </div>
              <div>
                <label htmlFor={f('sys-port')} className="label-text">Port</label>
                <input id={f('sys-port')} type="number" min={1} max={65535} value={draft.syslog.port ?? ''} onChange={(e) => setSyslog({ port: Number(e.target.value) })} className="input-field w-full font-mono" />
              </div>
              <div>
                <label htmlFor={f('sys-proto')} className="label-text">Transport</label>
                <select id={f('sys-proto')} value={draft.syslog.protocol} onChange={(e) => setSyslog({ protocol: e.target.value })} className="select-field w-full">
                  {view.options.syslog_protocols.map((p) => (
                    <option key={p} value={p}>{p.toUpperCase()}</option>
                  ))}
                </select>
              </div>
              <div>
                <label htmlFor={f('sys-fmt')} className="label-text">Format</label>
                <select id={f('sys-fmt')} value={draft.syslog.format} onChange={(e) => setSyslog({ format: e.target.value })} className="select-field w-full">
                  {view.options.syslog_formats.map((p) => (
                    <option key={p} value={p}>{p.toUpperCase()}</option>
                  ))}
                </select>
              </div>
              <div>
                <label htmlFor={f('sys-fac')} className="label-text">Facility</label>
                <input id={f('sys-fac')} type="text" value={String(draft.syslog.facility ?? '')} onChange={(e) => setSyslog({ facility: e.target.value })} className="input-field w-full font-mono" placeholder="local0" />
              </div>
              {draft.syslog.protocol === 'tls' && (
                <>
                  <div className="sm:col-span-2">
                    <label htmlFor={f('sys-ca')} className="label-text">CA certificate path (optional)</label>
                    <input id={f('sys-ca')} type="text" value={draft.syslog.ca_cert ?? ''} onChange={(e) => setSyslog({ ca_cert: e.target.value })} className="input-field w-full font-mono" />
                  </div>
                  <label htmlFor={f('sys-tlsv')} className="flex items-center gap-2 text-sm text-gray-300 self-end pb-2">
                    <input id={f('sys-tlsv')} type="checkbox" checked={draft.syslog.tls_verify} onChange={(e) => setSyslog({ tls_verify: e.target.checked })} className="accent-amber-500" />
                    Verify certificate
                  </label>
                </>
              )}
            </div>
            <TestRow output="syslog" testing={testing} result={testResults.syslog} onTest={test} disabled={readOnly} />
          </fieldset>

          <fieldset className="space-y-3 p-4 rounded-lg border border-[#2a2a3a]" disabled={readOnly}>
            <legend className="px-1 text-sm font-medium text-gray-300">HTTP (JSON)</legend>
            <label htmlFor={f('http-en')} className="flex items-center gap-2 text-sm text-gray-300">
              <input id={f('http-en')} type="checkbox" checked={draft.http.enabled} onChange={(e) => setHttp({ enabled: e.target.checked })} className="accent-amber-500" />
              Enabled
            </label>
            <div>
              <label htmlFor={f('http-url')} className="label-text">URL</label>
              <input
                id={f('http-url')}
                type="text"
                autoComplete="off"
                value={draft.http.url}
                onChange={(e) => setHttp({ url: e.target.value })}
                className="input-field w-full font-mono"
                placeholder={maskedUrl ? `${maskedUrl} (saved; leave blank to keep)` : 'https://siem.example.lan/ingest'}
              />
            </div>
            <div>
              <label htmlFor={f('http-h')} className="label-text">Headers (JSON, optional)</label>
              <input
                id={f('http-h')}
                type="text"
                autoComplete="off"
                value={draft.http.headers}
                onChange={(e) => setHttp({ headers: e.target.value })}
                className="input-field w-full font-mono"
                placeholder='{"Authorization": "Splunk ..."}'
              />
              <p className="text-xs text-gray-600 mt-1">Saved header values are hidden; leave them as shown to keep them.</p>
            </div>
            <label htmlFor={f('http-tls')} className="flex items-center gap-2 text-sm text-gray-300">
              <input id={f('http-tls')} type="checkbox" checked={draft.http.verify_tls} onChange={(e) => setHttp({ verify_tls: e.target.checked })} className="accent-amber-500" />
              Verify TLS certificate
            </label>
            <TestRow output="http" testing={testing} result={testResults.http} onTest={test} disabled={readOnly} />
          </fieldset>

          <div className="flex items-center gap-3">
            <button type="submit" disabled={readOnly || saving} className="btn-primary text-sm disabled:opacity-50">
              {saving ? 'Saving...' : 'Save forwarding'}
            </button>
            {saveMsg && (
              <span role={saveMsg.ok ? 'status' : 'alert'} className={saveMsg.ok ? 'text-sm text-green-400' : 'text-sm text-red-400'}>
                {saveMsg.text}
              </span>
            )}
          </div>
        </form>
      )}

      {view && Object.keys(view.stats).length > 0 && (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <caption className="text-left text-xs text-gray-500 uppercase tracking-wider pb-2">Delivery</caption>
            <thead>
              <tr className="border-b border-[#2a2a3a]">
                {['Output', 'Sent', 'Queued', 'Dropped', 'Failures', 'Last success', 'Last error'].map((h) => (
                  <th key={h} className="px-3 py-2 text-left text-xs font-medium text-gray-500 uppercase">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-[#2a2a3a]/50">
              {Object.entries(view.stats).map(([name, st]) => (
                <tr key={name}>
                  <td className="px-3 py-2 text-gray-300">{name}</td>
                  <td className="px-3 py-2 font-mono text-gray-400">{formatNumber(st.sent)}</td>
                  <td className="px-3 py-2 font-mono text-gray-400">{formatNumber(st.queued)}</td>
                  <td className="px-3 py-2 font-mono text-gray-400">{formatNumber(st.dropped)}</td>
                  <td className="px-3 py-2 font-mono text-gray-400">{formatNumber(st.failures)}</td>
                  <td className="px-3 py-2 text-gray-500">{st.last_success ? formatRelativeTime(st.last_success) : 'Never'}</td>
                  <td className="px-3 py-2 text-red-400/80 max-w-xs truncate" title={st.last_error ?? ''}>{st.last_error ?? '-'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function TestRow({
  output,
  testing,
  result,
  onTest,
  disabled,
}: {
  output: 'syslog' | 'http';
  testing: string | null;
  result?: ForwardingTestResult;
  onTest: (o: 'syslog' | 'http') => void;
  disabled: boolean;
}) {
  return (
    <div className="flex flex-wrap items-center gap-3">
      <button
        type="button"
        onClick={() => onTest(output)}
        disabled={disabled || testing !== null}
        className="btn-secondary text-xs inline-flex items-center gap-1.5 disabled:opacity-50"
      >
        <Send className="w-3.5 h-3.5" aria-hidden="true" />
        {testing === output ? 'Sending...' : 'Send test event'}
      </button>
      {result && (
        <span role="status" className={result.ok ? 'text-xs text-green-400 inline-flex items-center gap-1' : 'text-xs text-red-400 inline-flex items-center gap-1'}>
          {result.ok ? <CheckCircle className="w-3.5 h-3.5" aria-hidden="true" /> : <XCircle className="w-3.5 h-3.5" aria-hidden="true" />}
          {result.ok ? 'Delivered' : result.error || 'Failed'}
        </span>
      )}
    </div>
  );
}

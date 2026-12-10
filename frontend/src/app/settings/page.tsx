'use client';

import React, { useEffect, useState } from 'react';
import { useShallow } from 'zustand/react/shallow';
import {
  Settings,
  AlertTriangle,
  Webhook,
  Copy,
  Check,
} from 'lucide-react';
import { useStore } from '@/stores/useStore';
import { fetchCanaryWebhook } from '@/lib/api';
import { useUrlFilters } from '@/utils/useUrlFilters';
import SecuritySection from '@/components/settings/SecuritySection';
import IntegrationsSection from '@/components/settings/IntegrationsSection';
import SensorsSection from '@/components/settings/SensorsSection';
import SystemSection from '@/components/settings/SystemSection';
import type { SettingsSection, CanaryWebhookInfo } from '@/lib/api';
import clsx from 'clsx';

function SettingValue({ value, type }: { value: string; type: string }) {
  if (value === 'Not configured') {
    return <span className="text-gray-600 italic">Not configured</span>;
  }

  if (type === 'bool') {
    const enabled = value === 'true';
    return (
      <span
        className={clsx(
          'inline-flex items-center px-2 py-0.5 rounded-full text-xs font-medium',
          enabled
            ? 'bg-green-500/10 text-green-400 border border-green-500/20'
            : 'bg-gray-500/10 text-gray-500 border border-gray-500/20'
        )}
      >
        {enabled ? 'Enabled' : 'Disabled'}
      </span>
    );
  }

  return <span className="text-gray-300 font-mono text-sm">{value}</span>;
}

function SectionCard({ section }: { section: SettingsSection }) {
  return (
    <div className="card">
      <div className="px-5 py-4 border-b border-[#2a2a3a]">
        <h3 className="text-sm font-semibold text-gray-200">
          {section.label}
        </h3>
      </div>
      <div className="px-5 divide-y divide-[#2a2a3a]/50">
        {section.settings.map((setting) => (
          <div
            key={setting.key}
            className="flex items-center justify-between gap-4 py-3"
          >
            <div className="flex-1 min-w-0">
              <span className="text-sm text-gray-400">{setting.label}</span>
              <span className="text-xs text-gray-700 font-mono ml-2">
                {setting.key}
              </span>
            </div>
            <div className="shrink-0">
              <SettingValue value={setting.value} type={setting.type} />
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

const TABS = [
  { id: 'general', label: 'General' },
  { id: 'security', label: 'Security' },
  { id: 'integrations', label: 'Integrations' },
  { id: 'sensors', label: 'Sensors' },
  { id: 'system', label: 'System' },
] as const;

type TabId = (typeof TABS)[number]['id'];

export default function SettingsPage() {
  const { getParam, setParam } = useUrlFilters();
  const requested = getParam('tab');
  const tab: TabId = TABS.some((t) => t.id === requested) ? (requested as TabId) : 'general';

  const onTabKey = (e: React.KeyboardEvent, index: number) => {
    let next = index;
    if (e.key === 'ArrowRight') next = (index + 1) % TABS.length;
    else if (e.key === 'ArrowLeft') next = (index - 1 + TABS.length) % TABS.length;
    else return;
    e.preventDefault();
    setParam('tab', TABS[next].id === 'general' ? '' : TABS[next].id);
    document.getElementById(`settings-tab-${TABS[next].id}`)?.focus();
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h1 className="text-2xl font-bold text-gray-100 flex items-center gap-2">
          <Settings className="w-6 h-6 text-amber-500" />
          Settings
        </h1>
      </div>

      <div role="tablist" aria-label="Settings sections" className="flex flex-wrap gap-1 border-b border-[#2a2a3a]">
        {TABS.map((t, i) => (
          <button
            key={t.id}
            id={`settings-tab-${t.id}`}
            type="button"
            role="tab"
            aria-selected={tab === t.id}
            aria-controls={`settings-panel-${t.id}`}
            tabIndex={tab === t.id ? 0 : -1}
            onClick={() => setParam('tab', t.id === 'general' ? '' : t.id)}
            onKeyDown={(e) => onTabKey(e, i)}
            className={clsx(
              'px-4 py-2 text-sm font-medium border-b-2 -mb-px transition-colors',
              tab === t.id
                ? 'border-amber-500 text-amber-400'
                : 'border-transparent text-gray-500 hover:text-gray-300'
            )}
          >
            {t.label}
          </button>
        ))}
      </div>

      <div role="tabpanel" id={`settings-panel-${tab}`} aria-labelledby={`settings-tab-${tab}`}>
        {tab === 'general' && <GeneralSection />}
        {tab === 'security' && <SecuritySection />}
        {tab === 'integrations' && <IntegrationsSection />}
        {tab === 'sensors' && <SensorsSection />}
        {tab === 'system' && <SystemSection />}
      </div>
    </div>
  );
}

function GeneralSection() {
  const { settings, settingsLoading, settingsError, fetchSettings } = useStore(
    useShallow((s) => ({
      settings: s.settings,
      settingsLoading: s.settingsLoading,
      settingsError: s.settingsError,
      fetchSettings: s.fetchSettings,
    }))
  );

  useEffect(() => {
    fetchSettings();
  }, [fetchSettings]);

  return (
    <div className="space-y-6">
      <p className="text-sm text-gray-500">
        Configuration is managed via the <code className="text-amber-500/80 bg-amber-500/5 px-1.5 py-0.5 rounded-sm text-xs">.env</code> file. Values shown here are read-only.
      </p>

      {settingsError && (
        <div role="alert" className="card p-4 border-red-500/30 bg-red-500/5 text-red-400 text-sm flex items-center gap-2">
          <AlertTriangle className="w-4 h-4" />
          {settingsError}
        </div>
      )}

      {settingsLoading && !settings ? (
        <div className="card p-12 text-center">
          <div className="inline-block w-6 h-6 border-2 border-amber-500/30 border-t-amber-500 rounded-full animate-spin" />
          <p className="mt-3 text-sm text-gray-500">Loading settings...</p>
        </div>
      ) : settings ? (
        settings.sections.map((section) => <SectionCard key={section.id} section={section} />)
      ) : null}

      <CanaryWebhookSection />
    </div>
  );
}

// ---------------------------------------------------------------------------
// Canarytokens Webhook Section
// ---------------------------------------------------------------------------

function CanaryWebhookSection() {
  const readOnly = useStore((s) => s.readOnly);
  const [info, setInfo] = useState<CanaryWebhookInfo | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    // The URL embeds the per-install secret that authenticates canary
    // triggers; read-only (demo) viewers must not be able to forge them.
    if (readOnly) return;
    let active = true;
    fetchCanaryWebhook()
      .then((data) => {
        if (active) setInfo(data);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : 'Failed to load');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [readOnly]);

  const handleCopy = async () => {
    if (!info?.webhook_url) return;
    try {
      await navigator.clipboard.writeText(info.webhook_url);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard API unavailable (e.g. non-HTTPS context) — user can select manually.
    }
  };

  return (
    <div className="card p-5">
      <h3 className="text-sm font-semibold text-gray-200 mb-1 flex items-center gap-2">
        <Webhook className="w-4 h-4 text-amber-500" />
        Canarytokens Webhook
      </h3>
      <p className="text-xs text-gray-500 mb-4">
        Paste this URL into a token&apos;s webhook field at{' '}
        <span className="text-amber-500/80">canarytokens.org</span> so remote
        triggers appear here as critical events.
      </p>

      {readOnly ? (
        <p className="text-sm text-amber-400/80 bg-amber-500/5 border border-amber-500/20 rounded-lg px-3 py-2">
          The webhook URL contains a secret and is hidden in read-only mode.
        </p>
      ) : loading ? (
        <div className="text-sm text-gray-500">Loading…</div>
      ) : error ? (
        <div className="flex items-center gap-2 text-sm text-red-400">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          {error}
        </div>
      ) : info && !info.enabled ? (
        <p className="text-sm text-amber-400/80 bg-amber-500/5 border border-amber-500/20 rounded-lg px-3 py-2">
          The webhook listener is disabled. Set{' '}
          <code className="font-mono text-xs">WEBHOOK_ENABLED=true</code> in your{' '}
          <code className="font-mono text-xs">.env</code> to enable it.
        </p>
      ) : info?.webhook_url ? (
        <div className="flex items-center gap-2 max-w-2xl">
          <code className="flex-1 min-w-0 truncate text-sm font-mono text-gray-300 bg-[#0a0a0f] border border-[#2a2a3a] rounded-lg px-3 py-2">
            {info.webhook_url}
          </code>
          <button
            type="button"
            onClick={handleCopy}
            className="btn-secondary shrink-0 text-sm inline-flex items-center gap-1.5"
            title="Copy to clipboard"
          >
            {copied ? (
              <>
                <Check className="w-4 h-4 text-green-400" /> Copied
              </>
            ) : (
              <>
                <Copy className="w-4 h-4" /> Copy
              </>
            )}
          </button>
        </div>
      ) : null}
    </div>
  );
}

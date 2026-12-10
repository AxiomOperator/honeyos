'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import clsx from 'clsx';
import Image from 'next/image';
import {
  LayoutDashboard,
  Activity,
  Users,
  Terminal,
  Bell,
  Globe,
  Settings,
  ChevronLeft,
  Server,
  KeyRound,
  LogOut,
  ShieldAlert,
  Footprints,
} from 'lucide-react';
import { useStore } from '@/stores/useStore';
import { authLogout } from '@/lib/api';

const navItems = [
  { href: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { href: '/incidents', label: 'Incidents', icon: ShieldAlert },
  { href: '/events', label: 'Events', icon: Activity },
  { href: '/attackers', label: 'Attackers', icon: Users },
  { href: '/credentials', label: 'Credentials', icon: KeyRound },
  { href: '/sessions', label: 'Sessions', icon: Terminal },
  { href: '/honeypots', label: 'Honeypots', icon: Server },
  { href: '/alerts', label: 'Alerts', icon: Bell },
  { href: '/breadcrumbs', label: 'Breadcrumbs', icon: Footprints },
  { href: '/network', label: 'Network', icon: Globe },
  { href: '/settings', label: 'Settings', icon: Settings },
];

interface AppShellProps {
  children: React.ReactNode;
}

export default function AppShell({ children }: AppShellProps) {
  const pathname = usePathname();
  const sidebarOpen = useStore((s) => s.sidebarOpen);
  const toggleSidebar = useStore((s) => s.toggleSidebar);
  const fetchDashboard = useStore((s) => s.fetchDashboard);
  const [signingOut, setSigningOut] = useState(false);
  const [signOutError, setSignOutError] = useState<string | null>(null);
  const openIncidentCount = useStore((s) => s.openIncidentCount);
  const fetchOpenIncidentCount = useStore((s) => s.fetchOpenIncidentCount);

  // Keep the open-incident badge current on every page.
  useEffect(() => {
    void fetchOpenIncidentCount();
    const interval = setInterval(() => void fetchOpenIncidentCount(), 30000);
    return () => clearInterval(interval);
  }, [fetchOpenIncidentCount, pathname]);

  const handleActiveNavClick = (href: string) => {
    if (href === '/dashboard') {
      // No argument: reload the timeline window the user has selected.
      void fetchDashboard();
    }
  };

  const handleSignOut = async () => {
    setSigningOut(true);
    setSignOutError(null);
    try {
      await authLogout();
      // A full reload drops every cached slice of the previous session.
      window.location.reload();
    } catch (err) {
      setSignOutError(err instanceof Error ? err.message : 'Sign out failed');
      setSigningOut(false);
    }
  };

  return (
    <div className="flex h-screen overflow-hidden bg-[#0a0a0f]">
      {/* Sidebar */}
      <aside
        className={clsx(
          'flex flex-col border-r border-[#2a2a3a] bg-[#111118] transition-all duration-300 shrink-0',
          sidebarOpen ? 'w-60' : 'w-16'
        )}
      >
        {/* Logo */}
        <div className="flex items-center justify-between px-4 py-5 border-b border-[#2a2a3a]">
          {sidebarOpen ? (
            <div className="flex items-center gap-3">
              <Image
                src="/images/logo-icon.png"
                alt=""
                width={32}
                height={32}
                className="shrink-0"
              />
              <Image
                src="/images/logo-text-white.png"
                alt="HoneyOS"
                width={110}
                height={26}
                className="shrink-0"
              />
            </div>
          ) : (
            <button
              type="button"
              onClick={toggleSidebar}
              className="flex items-center rounded-sm"
              title="Expand sidebar"
              aria-label="Expand sidebar"
              aria-expanded={false}
            >
              <Image
                src="/images/logo-icon.png"
                alt=""
                width={32}
                height={32}
                className="shrink-0"
              />
            </button>
          )}
          {sidebarOpen && (
            <button
              type="button"
              onClick={toggleSidebar}
              className="p-1 rounded-sm text-gray-500 hover:text-gray-300 hover:bg-[#1c1c28] transition-colors"
              title="Collapse sidebar"
              aria-label="Collapse sidebar"
              aria-expanded={true}
            >
              <ChevronLeft className="w-4 h-4" aria-hidden="true" />
            </button>
          )}
        </div>

        {/* Navigation */}
        <nav className="flex-1 py-4 px-2 space-y-1 overflow-y-auto" aria-label="Main">
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive = pathname === item.href || pathname.startsWith(item.href + '/');
            const badge =
              item.href === '/incidents' && openIncidentCount ? openIncidentCount : 0;
            const badgeText = badge > 99 ? '99+' : String(badge);
            const label = badge ? `${item.label} (${badge} open)` : item.label;

            return (
              <Link
                key={item.href}
                href={item.href}
                onClick={isActive ? () => handleActiveNavClick(item.href) : undefined}
                className={clsx(
                  'flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-all duration-200',
                  isActive
                    ? 'bg-amber-500/10 text-amber-400 border border-amber-500/20'
                    : 'text-gray-400 hover:text-gray-200 hover:bg-[#1c1c28] border border-transparent'
                )}
                title={!sidebarOpen ? label : undefined}
                aria-label={!sidebarOpen || badge ? label : undefined}
                aria-current={isActive ? 'page' : undefined}
              >
                <span className="relative shrink-0">
                  <Icon className={clsx('w-5 h-5', isActive && 'text-amber-500')} aria-hidden="true" />
                  {badge > 0 && !sidebarOpen && (
                    <span className="absolute -top-1.5 -right-1.5 w-2.5 h-2.5 rounded-full bg-red-500" aria-hidden="true" />
                  )}
                </span>
                {sidebarOpen && <span className="flex-1">{item.label}</span>}
                {sidebarOpen && badge > 0 && (
                  <span
                    className="px-1.5 min-w-5 text-center rounded-full text-xs font-semibold bg-red-500/20 text-red-400 border border-red-500/30"
                    aria-hidden="true"
                  >
                    {badgeText}
                  </span>
                )}
              </Link>
            );
          })}
        </nav>

        {/* Sign out */}
        <div className="border-t border-[#2a2a3a] p-2">
          {signOutError && (
            <p role="alert" className="px-2 pb-2 text-xs text-red-400" title={signOutError}>
              {sidebarOpen ? signOutError : '!'}
            </p>
          )}
          <button
            type="button"
            onClick={handleSignOut}
            disabled={signingOut}
            className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-lg text-gray-500 hover:text-red-400 hover:bg-[#1c1c28] transition-colors text-sm disabled:opacity-50"
            title={!sidebarOpen ? 'Sign Out' : undefined}
            aria-label={!sidebarOpen ? 'Sign Out' : undefined}
          >
            <LogOut className="w-4 h-4 shrink-0" aria-hidden="true" />
            {sidebarOpen && <span>{signingOut ? 'Signing Out...' : 'Sign Out'}</span>}
          </button>
        </div>
      </aside>

      {/* Main content */}
      <main className="flex-1 overflow-y-auto">
        <div className="p-6 lg:p-8">{children}</div>
      </main>
    </div>
  );
}

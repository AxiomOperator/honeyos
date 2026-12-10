import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { Attacker, PaginatedResponse } from '@/lib/api';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    getAttackers: vi.fn(),
    getDashboardSummary: vi.fn(),
    getDashboardTimeline: vi.fn(),
  };
});

import { getAttackers, getDashboardSummary, getDashboardTimeline } from '@/lib/api';
import { useStore, DEFAULT_DASHBOARD_HOURS } from './useStore';

/** A promise plus the function that resolves it, so tests choose the order. */
function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function page(ips: string[]): PaginatedResponse<Attacker> {
  return {
    items: ips.map((ip) => ({ ip }) as Attacker),
    total: ips.length,
    page: 1,
    per_page: 25,
    pages: 1,
  };
}

describe('store request sequencing', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    useStore.setState({
      attackers: [],
      attackersLoading: false,
      attackersError: null,
      dashboardHours: DEFAULT_DASHBOARD_HOURS,
    });
  });

  it('ignores a slow earlier response that arrives after a newer one', async () => {
    const first = deferred<PaginatedResponse<Attacker>>();
    const second = deferred<PaginatedResponse<Attacker>>();
    vi.mocked(getAttackers)
      .mockReturnValueOnce(first.promise)
      .mockReturnValueOnce(second.promise);

    const { fetchAttackers } = useStore.getState();
    const p1 = fetchAttackers({ search: '10.0' });
    const p2 = fetchAttackers({ search: '10.0.0.5' });

    // The newer request answers first...
    second.resolve(page(['10.0.0.5']));
    await p2;
    // ...then the stale one straggles in.
    first.resolve(page(['10.0.0.1', '10.0.0.5', '10.0.9.9']));
    await p1;

    const state = useStore.getState();
    expect(state.attackers.map((a) => a.ip)).toEqual(['10.0.0.5']);
    expect(state.attackersLoading).toBe(false);
  });

  it('ignores a stale error as well as stale data', async () => {
    const first = deferred<PaginatedResponse<Attacker>>();
    const second = deferred<PaginatedResponse<Attacker>>();
    vi.mocked(getAttackers)
      .mockReturnValueOnce(first.promise)
      .mockReturnValueOnce(second.promise);

    const { fetchAttackers } = useStore.getState();
    const p1 = fetchAttackers({ page: 1 });
    const p2 = fetchAttackers({ page: 2 });
    second.resolve(page(['1.2.3.4']));
    await p2;
    first.reject(new Error('timeout'));
    await p1;

    expect(useStore.getState().attackersError).toBeNull();
    expect(useStore.getState().attackers.map((a) => a.ip)).toEqual(['1.2.3.4']);
  });

  it('remembers the selected dashboard window for argument-less reloads', async () => {
    vi.mocked(getDashboardSummary).mockResolvedValue({} as never);
    vi.mocked(getDashboardTimeline).mockResolvedValue([]);

    const { fetchDashboard } = useStore.getState();
    await fetchDashboard(48);
    // e.g. the sidebar "Dashboard" click or the 30s poll
    await fetchDashboard();

    expect(useStore.getState().dashboardHours).toBe(48);
    expect(vi.mocked(getDashboardSummary).mock.calls.map((c) => c[0])).toEqual([48, 48]);
    expect(vi.mocked(getDashboardTimeline).mock.calls.map((c) => c[0])).toEqual([48, 48]);
  });

  it('keeps the newest dashboard window when an older request finishes last', async () => {
    const slow = deferred<never>();
    vi.mocked(getDashboardSummary)
      .mockReturnValueOnce(slow.promise)
      .mockResolvedValueOnce({ total_events: 48 } as never);
    vi.mocked(getDashboardTimeline).mockResolvedValue([]);

    const { fetchDashboard } = useStore.getState();
    const p6 = fetchDashboard(6);
    await fetchDashboard(48);
    slow.resolve({ total_events: 6 } as never);
    await p6;

    expect(useStore.getState().dashboardSummary?.total_events).toBe(48);
    expect(useStore.getState().dashboardHours).toBe(48);
  });
});

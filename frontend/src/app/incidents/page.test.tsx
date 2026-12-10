import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { Incident } from '@/lib/api';

let search = new URLSearchParams();
const replace = vi.fn((url: string) => {
  search = new URLSearchParams(url.split('?')[1] ?? '');
});
vi.mock('next/navigation', () => ({
  useSearchParams: () => search,
  useRouter: () => ({ replace, push: vi.fn() }),
  usePathname: () => '/incidents',
}));

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    getIncidents: vi.fn(),
    acknowledgeIncidents: vi.fn(),
    getSensors: vi.fn(),
  };
});

import { getIncidents, acknowledgeIncidents, getSensors } from '@/lib/api';
import { useStore } from '@/stores/useStore';
import IncidentsPage from './page';

function incident(overrides: Partial<Incident>): Incident {
  return {
    id: 'inc-1',
    source_ip: '192.168.1.50',
    sensor_id: null,
    status: 'open',
    severity: 'critical',
    first_seen: '2026-12-01T10:00:00Z',
    last_seen: '2026-12-01T10:05:00Z',
    event_count: 12,
    protocols: ['ssh'],
    summary: 'SSH brute force',
    notes: null,
    is_internal: true,
    acknowledged_at: null,
    acknowledged_by: null,
    ...overrides,
  };
}

describe('IncidentsPage', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    search = new URLSearchParams('status=open&severity=critical&is_internal=true');
    useStore.setState({ readOnly: false, incidents: [], openIncidentCount: null });
    vi.mocked(getSensors).mockResolvedValue({ mode: 'standalone', items: [], link: null });
    vi.mocked(getIncidents).mockResolvedValue({
      items: [incident({}), incident({ id: 'inc-2', source_ip: '203.0.113.9', is_internal: false, severity: 'high' })],
      total: 2,
      page: 1,
      per_page: 25,
      pages: 1,
    });
  });

  it('loads incidents with the filters from the URL and shows badges', async () => {
    render(<IncidentsPage />);
    expect(await screen.findByText('192.168.1.50')).toBeInTheDocument();
    expect(getIncidents).toHaveBeenCalledWith(
      expect.objectContaining({ page: 1, status: 'open', severity: 'critical', is_internal: 'true' })
    );
    const row = screen.getByText('192.168.1.50').closest('tr')!;
    expect(within(row).getByText('Internal')).toBeInTheDocument();
    expect(within(row).getByText('Critical')).toBeInTheDocument();
    expect(screen.getByLabelText('Status')).toHaveValue('open');
  });

  it('changing a filter writes it to the URL', async () => {
    const user = userEvent.setup();
    render(<IncidentsPage />);
    await screen.findByText('192.168.1.50');
    await user.selectOptions(screen.getByLabelText('Severity'), 'high');
    expect(replace).toHaveBeenCalledWith(expect.stringContaining('severity=high'));
  });

  it('acknowledges the selected incidents', async () => {
    const user = userEvent.setup();
    vi.mocked(acknowledgeIncidents).mockResolvedValue({ updated: 1 });
    render(<IncidentsPage />);
    await screen.findByText('192.168.1.50');

    const ackButton = screen.getByRole('button', { name: /acknowledge selected/i });
    expect(ackButton).toBeDisabled();
    await user.click(screen.getByLabelText('Select incident from 203.0.113.9'));
    await user.click(screen.getByRole('button', { name: /acknowledge selected \(1\)/i }));

    await waitFor(() => expect(acknowledgeIncidents).toHaveBeenCalledWith({ ids: ['inc-2'] }));
    expect(await screen.findByText('Acknowledged 1 incident')).toBeInTheDocument();
  });

  it('acknowledges every open incident after confirmation', async () => {
    const user = userEvent.setup();
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    vi.mocked(acknowledgeIncidents).mockResolvedValue({ updated: 7 });
    render(<IncidentsPage />);
    await screen.findByText('192.168.1.50');
    await user.click(screen.getByRole('button', { name: /acknowledge all open/i }));
    await waitFor(() => expect(acknowledgeIncidents).toHaveBeenCalledWith({ all_open: true }));
  });
});

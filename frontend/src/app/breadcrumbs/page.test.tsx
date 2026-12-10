import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, it, expect, vi, beforeEach } from 'vitest';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    getBreadcrumbs: vi.fn(),
    getBreadcrumbTypes: vi.fn(),
    createBreadcrumb: vi.fn(),
    deleteBreadcrumb: vi.fn(),
  };
});

import { getBreadcrumbs, getBreadcrumbTypes, createBreadcrumb, deleteBreadcrumb } from '@/lib/api';
import { useStore } from '@/stores/useStore';
import BreadcrumbsPage from './page';

const SECRET = 'Host db01\n  User svc_backup\n  IdentityFile ~/.ssh/id_backup';

describe('BreadcrumbsPage', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    useStore.setState({ readOnly: false, breadcrumbs: [] });
    vi.mocked(getBreadcrumbTypes).mockResolvedValue({
      types: [
        { type: 'ssh_config', name: 'SSH config', plant: '~/.ssh/config on a Linux admin box' },
        { type: 'credentials_txt', name: 'Credentials file', plant: 'Desktop of a workstation' },
      ],
    });
    vi.mocked(getBreadcrumbs).mockResolvedValue({ breadcrumbs: [], default_host: '10.0.0.5' });
  });

  it('shows generated content once, then never again', async () => {
    const user = userEvent.setup();
    vi.mocked(createBreadcrumb).mockResolvedValue({
      id: 'bc-1',
      type: 'ssh_config',
      label: 'build server',
      host: '10.0.0.5',
      username: 'svc_backup',
      filename: 'config',
      created_at: '2026-12-01T00:00:00Z',
      last_triggered_at: null,
      trigger_count: 0,
      last_trigger: null,
      content: SECRET,
      files: [{ filename: 'config', content: SECRET }],
    });

    render(<BreadcrumbsPage />);
    await user.click(await screen.findByRole('button', { name: /new breadcrumb/i }));

    expect(screen.getByText(/Plant it: ~\/\.ssh\/config/)).toBeInTheDocument();
    expect(screen.getByLabelText('Honeypot host')).toHaveValue('10.0.0.5');
    await user.type(screen.getByLabelText('Label'), 'build server');
    await user.click(screen.getByRole('button', { name: 'Create' }));

    await waitFor(() =>
      expect(createBreadcrumb).toHaveBeenCalledWith({ type: 'ssh_config', label: 'build server', host: '10.0.0.5' })
    );
    const content = await screen.findByTestId('breadcrumb-content');
    expect(content.textContent).toBe(SECRET);
    expect(screen.getByRole('button', { name: /download/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /copy/i })).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /i have saved it/i }));
    expect(screen.queryByTestId('breadcrumb-content')).toBeNull();
    expect(screen.queryByText(/IdentityFile/)).toBeNull();
  });

  it('asks before deleting', async () => {
    const user = userEvent.setup();
    vi.mocked(getBreadcrumbs).mockResolvedValue({
      breadcrumbs: [{
        id: 'bc-9', type: 'rdp', label: 'reception PC', host: '10.0.0.5', username: 'admin', filename: 'x.rdp',
        created_at: null, last_triggered_at: null, trigger_count: 2,
        last_trigger: { event_id: 'ev-1', source_ip: '10.0.0.66', protocol: 'rdp', timestamp: null },
      }],
      default_host: '10.0.0.5',
    });
    vi.mocked(deleteBreadcrumb).mockResolvedValue(undefined);

    render(<BreadcrumbsPage />);
    expect(await screen.findByRole('link', { name: '10.0.0.66' })).toHaveAttribute('href', '/events?event=ev-1');
    await user.click(screen.getByRole('button', { name: 'Delete breadcrumb reception PC' }));
    expect(screen.getByRole('dialog', { name: 'Delete breadcrumb?' })).toBeInTheDocument();
    expect(deleteBreadcrumb).not.toHaveBeenCalled();
    await user.click(screen.getByRole('button', { name: 'Delete' }));
    await waitFor(() => expect(deleteBreadcrumb).toHaveBeenCalledWith('bc-9'));
  });

  it('hides creation in read-only mode', async () => {
    useStore.setState({ readOnly: true });
    render(<BreadcrumbsPage />);
    expect(await screen.findByText(/contents and downloads are hidden/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /new breadcrumb/i })).toBeDisabled();
  });
});

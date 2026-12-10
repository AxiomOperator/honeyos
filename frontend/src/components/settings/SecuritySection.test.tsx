import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, it, expect, vi, beforeEach } from 'vitest';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    getTwoFactorStatus: vi.fn(),
    startTwoFactorSetup: vi.fn(),
    enableTwoFactor: vi.fn(),
    authChangePassword: vi.fn(),
  };
});

import { getTwoFactorStatus, startTwoFactorSetup, enableTwoFactor, authChangePassword } from '@/lib/api';
import { useStore } from '@/stores/useStore';
import SecuritySection, { QrImage } from './SecuritySection';

const SVG = '<svg xmlns="http://www.w3.org/2000/svg"><rect width="10" height="10"/><script>alert(1)</script></svg>';

describe('QrImage', () => {
  it('renders the QR SVG as an <img> data URI, never as inline markup', () => {
    const { container } = render(<QrImage svg={SVG} />);
    const img = screen.getByRole('img', { name: /qr code/i });
    expect(img.getAttribute('src')).toBe(`data:image/svg+xml;charset=utf-8,${encodeURIComponent(SVG)}`);
    expect(container.querySelector('svg')).toBeNull();
    expect(container.querySelector('script')).toBeNull();
  });
});

describe('SecuritySection', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    useStore.setState({ readOnly: false });
  });

  it('walks through setup and shows the recovery codes once', async () => {
    const user = userEvent.setup();
    vi.mocked(getTwoFactorStatus)
      .mockResolvedValueOnce({ enabled: false, pending: false, recovery_codes_remaining: 0 })
      .mockResolvedValue({ enabled: true, pending: false, recovery_codes_remaining: 10 });
    vi.mocked(startTwoFactorSetup).mockResolvedValue({ secret: 'JBSWY3DPEHPK3PXP', otpauth_uri: 'otpauth://totp/HoneyOS?secret=JBSWY3DPEHPK3PXP', qr_svg: SVG });
    const codes = Array.from({ length: 10 }, (_, i) => `code-${i}`);
    vi.mocked(enableTwoFactor).mockResolvedValue({ recovery_codes: codes });

    render(<SecuritySection />);
    await user.click(await screen.findByRole('button', { name: /set up two-factor/i }));
    expect(await screen.findByText('JBSWY3DPEHPK3PXP')).toBeInTheDocument();
    expect(screen.getByRole('img', { name: /qr code/i })).toBeInTheDocument();

    await user.type(screen.getByLabelText('Code from the app'), '123456');
    await user.click(screen.getByRole('button', { name: 'Turn on' }));

    const list = await screen.findByRole('list', { name: 'Recovery codes' });
    expect(list.querySelectorAll('li')).toHaveLength(10);
    expect(enableTwoFactor).toHaveBeenCalledWith('123456');

    await user.click(screen.getByRole('button', { name: /i have saved them/i }));
    expect(screen.queryByRole('list', { name: 'Recovery codes' })).toBeNull();
    expect(screen.queryByText('code-0')).toBeNull();
  });

  it('sends a code with a password change when two-factor is on', async () => {
    const user = userEvent.setup();
    vi.mocked(getTwoFactorStatus).mockResolvedValue({ enabled: true, pending: false, recovery_codes_remaining: 8 });
    vi.mocked(authChangePassword).mockResolvedValue(undefined);

    render(<SecuritySection />);
    await user.type(await screen.findByLabelText('Authentication code'), '654321');
    await user.type(screen.getByLabelText('Current Password'), 'old-password');
    await user.type(screen.getByLabelText('New Password'), 'new-password');
    await user.type(screen.getByLabelText('Confirm New Password'), 'new-password');
    await user.click(screen.getByRole('button', { name: 'Change Password' }));

    expect(await screen.findByText('Password changed successfully')).toBeInTheDocument();
    expect(authChangePassword).toHaveBeenCalledWith('old-password', 'new-password', { code: '654321' });
  });
});

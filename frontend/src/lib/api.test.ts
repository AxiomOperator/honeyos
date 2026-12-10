import { describe, it, expect, vi, afterEach } from 'vitest';
import {
  fetchCanaryWebhook,
  buildQuery,
  getAllAttackers,
  getAlerts,
  authSetup,
  authLogout,
  setUnauthorizedHandler,
  UnauthorizedError,
  ApiRequestError,
  ATTACKERS_MAX_PER_PAGE,
} from './api';

function mockFetch(body: unknown, ok = true, status = 200) {
  const fn = vi.fn().mockResolvedValue({
    ok,
    status,
    json: async () => body,
  });
  vi.stubGlobal('fetch', fn);
  return fn;
}

describe('fetchCanaryWebhook', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('calls the canarytokens webhook endpoint and returns the parsed info', async () => {
    const info = {
      enabled: true,
      port: 7779,
      webhook_url: 'http://host:7779/canarytokens/secret123',
    };
    const fetchFn = mockFetch(info);

    const result = await fetchCanaryWebhook();

    expect(result).toEqual(info);
    const calledUrl = fetchFn.mock.calls[0][0] as string;
    expect(calledUrl).toContain('/api/webhooks/canarytokens');
  });

  it('passes through a disabled-webhook response', async () => {
    mockFetch({ enabled: false, webhook_url: null });

    const result = await fetchCanaryWebhook();

    expect(result.enabled).toBe(false);
    expect(result.webhook_url).toBeNull();
  });

  it('throws when the API responds with an error status', async () => {
    mockFetch({ error: 'boom', message: 'server error' }, false, 500);

    await expect(fetchCanaryWebhook()).rejects.toThrow();
  });
});

describe('buildQuery', () => {
  it('skips empty values and encodes the rest', () => {
    expect(buildQuery({ a: 1, b: '', c: undefined, d: null, e: 'x y&z' })).toBe('?a=1&e=x+y%26z');
    expect(buildQuery({})).toBe('');
  });
});

describe('401 handling', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('calls the unauthorized handler instead of reloading the page', async () => {
    mockFetch({ error: 'unauthorized', message: 'Authentication required' }, false, 401);
    const handler = vi.fn();
    const unregister = setUnauthorizedHandler(handler);
    const reload = vi.fn();
    vi.stubGlobal('location', { ...window.location, reload });

    await expect(getAlerts()).rejects.toBeInstanceOf(UnauthorizedError);
    expect(handler).toHaveBeenCalledOnce();
    expect(reload).not.toHaveBeenCalled();
    unregister();
  });
});

describe('error responses', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('carries the status, error code and backend message (e.g. 409 conflict)', async () => {
    mockFetch({ error: 'conflict', message: 'A scan is already running' }, false, 409);
    const err = await getAlerts().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiRequestError);
    expect(err).toMatchObject({ status: 409, code: 'conflict', message: 'A scan is already running' });
  });

  it('reports setup_required as an UnauthorizedError with that code', async () => {
    mockFetch({ error: 'setup_required', message: 'Setup required' }, false, 401);
    const unregister = setUnauthorizedHandler(() => {});
    const err = await getAlerts().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(UnauthorizedError);
    expect(err).toMatchObject({ status: 401, code: 'setup_required' });
    unregister();
  });
});

describe('getAllAttackers', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('pages through every result at the backend maximum page size', async () => {
    const pages = [
      { items: [{ ip: '1.1.1.1' }], total: 3, page: 1, per_page: 100, pages: 3 },
      { items: [{ ip: '2.2.2.2' }], total: 3, page: 2, per_page: 100, pages: 3 },
      { items: [{ ip: '3.3.3.3' }], total: 3, page: 3, per_page: 100, pages: 3 },
    ];
    const fetchFn = vi.fn();
    for (const p of pages) {
      fetchFn.mockResolvedValueOnce({ ok: true, status: 200, json: async () => p });
    }
    vi.stubGlobal('fetch', fetchFn);

    const all = await getAllAttackers({ protocol: 'ssh' });

    expect(all.map((a) => a.ip)).toEqual(['1.1.1.1', '2.2.2.2', '3.3.3.3']);
    expect(fetchFn).toHaveBeenCalledTimes(3);
    const urls = fetchFn.mock.calls.map((c) => String(c[0]));
    expect(urls.every((u) => u.includes(`per_page=${ATTACKERS_MAX_PER_PAGE}`))).toBe(true);
    expect(urls.every((u) => u.includes('protocol=ssh'))).toBe(true);
    expect(urls[2]).toContain('page=3');
  });
});

describe('auth calls', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('sends the setup token with first-run setup', async () => {
    const fetchFn = mockFetch({});
    await authSetup('correct horse', 'tok-123');
    const body = JSON.parse(fetchFn.mock.calls[0][1].body as string);
    expect(body).toEqual({ password: 'correct horse', setup_token: 'tok-123' });
  });

  it('surfaces the backend message when setup is refused', async () => {
    mockFetch({ error: 'forbidden', message: 'Invalid setup token' }, false, 403);
    await expect(authSetup('correct horse', 'wrong')).rejects.toThrow('Invalid setup token');
  });

  it('reports a failed logout instead of silently succeeding', async () => {
    mockFetch({ message: 'boom' }, false, 500);
    await expect(authLogout()).rejects.toThrow('boom');
  });

  it('treats a 401 on logout as already signed out', async () => {
    mockFetch({}, false, 401);
    await expect(authLogout()).resolves.toBeUndefined();
  });
});

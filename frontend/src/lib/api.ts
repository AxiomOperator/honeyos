/**
 * HoneyOS API Client
 *
 * The browser talks directly to the backend on port 7778.
 * getBaseUrl() auto-detects the backend URL from the current hostname.
 * Caddy terminates TLS on both :7777 (frontend) and :7778 (backend)
 * so HTTPS works without the backend needing its own certs.
 * Set API_URL in the frontend's environment to override this for
 * non-standard setups; the root layout injects it at request time as
 * window.__HONEYOS_API_URL__, so no rebuild is needed.
 */

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export interface Event {
  id: string;
  event_type: string;
  protocol: string;
  source_ip: string;
  source_port: number | null;
  destination_port: number | null;
  timestamp: string | null;
  severity: string;
  details: Record<string, unknown> | null;
  session_id: string | null;
  user_agent: string | null;
  raw_payload: string | null;
  geolocation: Record<string, unknown> | null;
  created_at: string | null;
  updated_at: string | null;
}

export interface ThreatIntelMatch {
  ioc: string;
  threat_type: string;
  malware: string;
  confidence_level: number;
  first_seen: string;
  tags: string[];
  reference: string | null;
  source: string;
}

export interface ThreatIntel {
  iocs_searched: string[];
  matches: ThreatIntelMatch[];
  analyzed_at: string;
  /** True when the session had more IOCs than the backend will look up. */
  truncated?: boolean;
}

/** One recorded keystroke, as stored by backend/services/session_recorder.py. */
export interface Keystroke {
  key: string;
  timestamp: string;
}

export interface SessionCommand {
  timestamp: string;
  command: string;
  output?: string;
}

export interface FileTransfer {
  filename: string;
  direction: string;
  size: number;
}

/** A session as listed by GET /api/sessions: no recordings. */
export interface SessionSummary {
  id: string;
  source_ip: string;
  protocol: string;
  start_time: string | null;
  end_time: string | null;
  duration_seconds: number | null;
  commands_count: number;
  status: string;
  /** Time of the last recorded activity (newer backends only). */
  last_activity?: string | null;
}

/** A session as returned by GET /api/sessions/:id, with its recordings. */
export interface Session extends SessionSummary {
  keystrokes: Keystroke[] | null;
  commands: SessionCommand[] | null;
  file_transfers: FileTransfer[] | null;
  threat_intel: ThreatIntel | null;
}

export interface Honeypot {
  id: string;
  name: string;
  protocol: string;
  port: number;
  enabled: boolean;
  description: string | null;
  config: Record<string, unknown> | null;
  last_activity: string | null;
  total_interactions: number;
}

export interface Alert {
  id: string;
  name: string;
  enabled: boolean;
  alert_type: string;
  config: Record<string, unknown> | null;
  conditions: Record<string, unknown> | null;
  last_sent: string | null;
  send_count: number;
}

export interface NetworkScan {
  id: string;
  target_host: string;
  scan_type: string;
  discovered_ports: Array<{ port: number; service: string; state: string }> | null;
  scan_duration_ms: number | null;
  timestamp: string | null;
  changes_detected: boolean;
  previous_scan_id: string | null;
}

export interface ThreatLevel {
  level: string;
  score: number;
  recent_events: number;
  high_severity_events: number;
  unique_attackers: number;
  recon_ips: number;
}

export interface DashboardSummary {
  connections_per_second: number;
  total_events: number;
  active_sessions: number;
  active_honeypots: number;
  threat_level: ThreatLevel;
  top_attackers: Array<{ ip: string; count: number; last_seen: string; country?: string; country_code?: string; org?: string }>;
  protocol_breakdown: Array<{ protocol: string; count: number }>;
  recent_events: Event[];
}

export interface TimelinePoint {
  timestamp: string;
  count: number;
}

export interface SettingItem {
  key: string;
  label: string;
  value: string;
  type: string;
}

export interface SettingsSection {
  id: string;
  label: string;
  settings: SettingItem[];
}

export interface SettingsSystem {
  version: string;
  database: string;
  uptime_seconds: number;
}

export interface SettingsResponse {
  sections: SettingsSection[];
  system: SettingsSystem;
}

export interface CanaryWebhookInfo {
  enabled: boolean;
  port?: number;
  webhook_url: string | null;
}

export async function fetchCanaryWebhook(): Promise<CanaryWebhookInfo> {
  return fetchApi<CanaryWebhookInfo>('/webhooks/canarytokens');
}

export interface ThrottleEntry {
  protocol: string;
  expires_in: number;
}

export interface Attacker {
  ip: string;
  event_count: number;
  first_seen: string | null;
  last_seen: string | null;
  protocols: string[];
  country: string | null;
  country_code: string | null;
  city: string | null;
  org: string | null;
  isp: string | null;
  lat: number | null;
  lon: number | null;
  throttled: ThrottleEntry[];
}

export interface AttackerParams {
  page?: number;
  per_page?: number;
  protocol?: string;
  country_code?: string;
  search?: string;
  sort_by?: string;
}

export interface PaginatedResponse<T> {
  items: T[];
  total: number;
  page: number;
  per_page: number;
  pages: number;
}

export interface TopUsername {
  username: string;
  count: number;
  protocols: string[];
}

export interface TopPassword {
  password: string;
  count: number;
}

export interface TopCombo {
  username: string;
  password: string;
  count: number;
  protocols: string[];
}

export interface CredentialsData {
  total_attempts: number;
  top_usernames: TopUsername[];
  top_passwords: TopPassword[];
  top_combos: TopCombo[];
}

export interface CredentialsParams {
  protocol?: string;
  limit?: number;
}

// ---------------------------------------------------------------------------
// Perimeter / Censys
// ---------------------------------------------------------------------------

export interface DeclaredPort {
  id: number;
  port: number;
  transport: string;
  label: string;
  source: "honeypot" | "user";
  created_at: string;
}

export interface PerimeterScan {
  id: string;
  public_ip: string;
  scan_source: string;
  censys_status?: string;
  declared_snapshot: DeclaredPort[];
  actual_ports: number[];
  unexpected_ports: number[];
  missing_ports: number[];
  drift_detected: boolean;
  timestamp: string;
}

export interface CensysPort {
  port: number;
  transport: string;
  service: string;
  product: string;
  version: string;
  banner: string;
}

export interface CensysSnapshot {
  id: string;
  ip: string;
  ports_data: CensysPort[];
  tags: string[];
  honeypot_flagged: boolean;
  vulns: string[];
  hostnames: string[];
  org: string | null;
  isp: string | null;
  os_name: string | null;
  censys_updated: string | null;
  timestamp: string;
}

export interface BannerComparison {
  port: number;
  protocol: string;
  configured_banner: string | null;
  censys_banner: string | null;
  match: boolean;
}

export interface PerimeterStatus {
  public_ip: string | null;
  censys_configured: boolean;
  drift_detected: boolean;
  honeypot_flagged: boolean;
  last_scan: string | null;
  declared_count: number;
  unexpected_count: number;
  missing_count: number;
}

export interface ApiError {
  error: string;
  message: string;
}

export interface AuthStatus {
  has_admin: boolean;
  authenticated: boolean;
  read_only: boolean;
  readonly_password?: string;
  /** First-run setup needs the one-time token from the backend logs. */
  setup_token_required?: boolean;
}

// ---------------------------------------------------------------------------
// Base URL & fetch helper
// ---------------------------------------------------------------------------

declare global {
  interface Window {
    __HONEYOS_API_URL__?: string;
  }
}

export function getBaseUrl(): string {
  if (typeof window !== 'undefined' && window.__HONEYOS_API_URL__) {
    return window.__HONEYOS_API_URL__;
  }
  if (typeof window !== 'undefined') {
    return `${window.location.protocol}//${window.location.hostname}:7778`;
  }
  return 'http://localhost:7778';
}

/**
 * Thrown by fetchApi for any non-2xx response. `message` is the backend's
 * own message when it sent one (e.g. "A scan is already running" for a 409,
 * or the reason a date filter was rejected with 400), so callers can show it
 * as is; `status` lets them special-case codes such as 409.
 */
export class ApiRequestError extends Error {
  readonly status: number;
  readonly code: string | undefined;

  constructor(message: string, status: number, code?: string) {
    super(message);
    this.name = 'ApiRequestError';
    this.status = status;
    this.code = code;
  }
}

/** Thrown by fetchApi when the backend answers 401. */
export class UnauthorizedError extends ApiRequestError {
  constructor(message = 'Authentication required', code?: string) {
    super(message, 401, code);
    this.name = 'UnauthorizedError';
  }
}

type UnauthorizedHandler = () => void;
let unauthorizedHandler: UnauthorizedHandler | null = null;

/**
 * Register what happens when any API call gets a 401 (the store uses this to
 * send AuthGate back to its login/setup screen). Returns an unregister
 * function.
 */
export function setUnauthorizedHandler(handler: UnauthorizedHandler | null): () => void {
  unauthorizedHandler = handler;
  return () => {
    if (unauthorizedHandler === handler) unauthorizedHandler = null;
  };
}

/** The JSON error body of a failed response, if it has one. */
async function readErrorBody(response: Response): Promise<Partial<ApiError>> {
  try {
    return ((await response.json()) as Partial<ApiError>) || {};
  } catch {
    // Response wasn't JSON (e.g., proxy returned HTML error page)
    return {};
  }
}

/** Error message from a failed response, falling back to `fallback`. */
async function readErrorMessage(response: Response, fallback: string): Promise<string> {
  return (await readErrorBody(response)).message || fallback;
}

/** Build "?a=1&b=2" from params, skipping undefined, null and empty values. */
export function buildQuery(params: object = {}): string {
  const searchParams = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== '') {
      searchParams.append(key, String(value));
    }
  }
  const query = searchParams.toString();
  return query ? `?${query}` : '';
}

async function fetchApi<T>(
  endpoint: string,
  options: RequestInit = {}
): Promise<T> {
  const url = `${getBaseUrl()}/api${endpoint}`;

  const defaultHeaders: Record<string, string> = {
    'Content-Type': 'application/json',
  };

  const response = await fetch(url, {
    ...options,
    credentials: 'include',
    headers: {
      ...defaultHeaders,
      ...options.headers,
    },
  });

  if (!response.ok) {
    const body = await readErrorBody(response);
    if (response.status === 401) {
      // Covers both an expired session and {error: "setup_required"} when no
      // admin exists yet: AuthGate re-checks status and shows the right screen.
      unauthorizedHandler?.();
      throw new UnauthorizedError(body.message || 'Authentication required', body.error);
    }
    throw new ApiRequestError(
      body.message || `HTTP ${response.status}: ${response.statusText}`,
      response.status,
      body.error
    );
  }

  // Handle 204 No Content
  if (response.status === 204) {
    return {} as T;
  }

  return response.json();
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

export interface EventParams {
  page?: number;
  per_page?: number;
  event_type?: string;
  protocol?: string;
  severity?: string;
  source_ip?: string;
  start_date?: string;
  end_date?: string;
}

export async function getEvents(params: EventParams = {}): Promise<PaginatedResponse<Event>> {
  return fetchApi<PaginatedResponse<Event>>(`/events${buildQuery(params)}`);
}

export async function getEvent(id: string): Promise<Event> {
  return fetchApi<Event>(`/events/${encodeURIComponent(id)}`);
}

/** URL of the server-side (formula-safe) CSV export for the given filters. */
export function getEventsExportUrl(params: Omit<EventParams, 'page' | 'per_page'> = {}): string {
  return `${getBaseUrl()}/api/events/export${buildQuery(params)}`;
}

// ---------------------------------------------------------------------------
// Attackers
// ---------------------------------------------------------------------------

/** Largest page the backend serves for /api/attackers. */
export const ATTACKERS_MAX_PER_PAGE = 100;

export async function getAttackers(params: AttackerParams = {}): Promise<PaginatedResponse<Attacker>> {
  return fetchApi<PaginatedResponse<Attacker>>(`/attackers${buildQuery(params)}`);
}

/** Every attacker matching the filters, fetched page by page (for exports). */
export async function getAllAttackers(
  params: Omit<AttackerParams, 'page' | 'per_page'> = {}
): Promise<Attacker[]> {
  const all: Attacker[] = [];
  let page = 1;
  let pages = 1;
  do {
    const data = await getAttackers({ ...params, page, per_page: ATTACKERS_MAX_PER_PAGE });
    all.push(...(data.items || []));
    pages = data.pages || 1;
    page += 1;
  } while (page <= pages);
  return all;
}

export async function getAttacker(ip: string): Promise<Attacker> {
  return fetchApi<Attacker>(`/attackers/${encodeURIComponent(ip)}`);
}

export async function getAttackerEvents(ip: string, params: EventParams = {}): Promise<PaginatedResponse<Event>> {
  return getEvents({ source_ip: ip, ...params });
}

// ---------------------------------------------------------------------------
// Credentials
// ---------------------------------------------------------------------------

export async function getCredentials(params: CredentialsParams = {}): Promise<CredentialsData> {
  return fetchApi<CredentialsData>(`/credentials${buildQuery(params)}`);
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

export interface SessionParams {
  page?: number;
  per_page?: number;
  protocol?: string;
  status?: string;
  source_ip?: string;
}

export async function getSessions(params: SessionParams = {}): Promise<PaginatedResponse<SessionSummary>> {
  return fetchApi<PaginatedResponse<SessionSummary>>(`/sessions${buildQuery(params)}`);
}

export async function getSession(id: string): Promise<Session> {
  return fetchApi<Session>(`/sessions/${encodeURIComponent(id)}`);
}

export async function getFeatures(): Promise<{ threatfox: boolean }> {
  return fetchApi<{ threatfox: boolean }>('/features');
}

/**
 * Look up a session's IOCs. Rejects with ApiRequestError status 409 if a
 * lookup for the same session is already in progress.
 */
export async function identifyMalware(sessionId: string): Promise<ThreatIntel> {
  return fetchApi<ThreatIntel>(`/sessions/${encodeURIComponent(sessionId)}/identify-malware`, {
    method: 'POST',
  });
}

// ---------------------------------------------------------------------------
// Honeypots
// ---------------------------------------------------------------------------

export async function getHoneypots(): Promise<Honeypot[]> {
  return fetchApi<Honeypot[]>('/honeypots');
}


// ---------------------------------------------------------------------------
// Alerts
// ---------------------------------------------------------------------------

export async function getAlerts(): Promise<Alert[]> {
  return fetchApi<Alert[]>('/alerts');
}

export async function createAlert(data: Partial<Alert>): Promise<Alert> {
  return fetchApi<Alert>('/alerts', {
    method: 'POST',
    body: JSON.stringify(data),
  });
}

export async function updateAlert(id: string, data: Partial<Alert>): Promise<Alert> {
  return fetchApi<Alert>(`/alerts/${id}`, {
    method: 'PUT',
    body: JSON.stringify(data),
  });
}

export async function testAlert(id: string): Promise<{ success: boolean; message: string }> {
  return fetchApi<{ success: boolean; message: string }>(`/alerts/${id}/test`, {
    method: 'POST',
  });
}

// ---------------------------------------------------------------------------
// Network Scans
// ---------------------------------------------------------------------------

export interface NetworkScanParams {
  page?: number;
  per_page?: number;
  target_host?: string;
}

export async function getNetworkScans(params: NetworkScanParams = {}): Promise<PaginatedResponse<NetworkScan>> {
  return fetchApi<PaginatedResponse<NetworkScan>>(`/network-scans${buildQuery(params)}`);
}

/**
 * Start a scan. Rejects with ApiRequestError status 409 while another scan
 * is running and 400 for an invalid target or port range; the error message
 * is the backend's and is meant to be shown to the user.
 */
export async function createNetworkScan(data: { target_host: string; scan_type?: string }): Promise<NetworkScan> {
  return fetchApi<NetworkScan>('/network-scans', {
    method: 'POST',
    body: JSON.stringify(data),
  });
}

// ---------------------------------------------------------------------------
// Dashboard
// ---------------------------------------------------------------------------

export async function getDashboardSummary(hours: number = 24): Promise<DashboardSummary> {
  return fetchApi<DashboardSummary>(`/dashboard/summary?hours=${hours}`);
}

export async function getDashboardTimeline(hours: number = 24): Promise<TimelinePoint[]> {
  return fetchApi<TimelinePoint[]>(`/dashboard/timeline?hours=${hours}`);
}

// ---------------------------------------------------------------------------
// Settings (read-only)
// ---------------------------------------------------------------------------

export async function getSettings(): Promise<SettingsResponse> {
  return fetchApi<SettingsResponse>('/settings');
}

// ---------------------------------------------------------------------------
// Authentication
// ---------------------------------------------------------------------------

// The auth endpoints use raw fetch rather than fetchApi: their 401s (wrong
// password, bad setup token) are answers to show in the form, not a sign
// that the session expired.

export async function getAuthStatus(): Promise<AuthStatus> {
  const url = `${getBaseUrl()}/api/auth/status`;
  const res = await fetch(url, { credentials: 'include' });
  if (!res.ok) {
    throw new Error(await readErrorMessage(res, `HTTP ${res.status}: ${res.statusText}`));
  }
  return res.json();
}

/**
 * First-run setup. `setupToken` is the one-time token the backend prints to
 * its logs on first start; the backend rejects setup without it.
 */
export async function authSetup(password: string, setupToken: string): Promise<void> {
  const url = `${getBaseUrl()}/api/auth/setup`;
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'include',
    body: JSON.stringify({ password, setup_token: setupToken }),
  });
  if (!res.ok) {
    throw new Error(await readErrorMessage(res, 'Setup failed'));
  }
}

export async function authLogin(password: string): Promise<void> {
  const url = `${getBaseUrl()}/api/auth/login`;
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'include',
    body: JSON.stringify({ password }),
  });
  if (!res.ok) {
    throw new Error(await readErrorMessage(res, 'Login failed'));
  }
}

export async function authLogout(): Promise<void> {
  const url = `${getBaseUrl()}/api/auth/logout`;
  const res = await fetch(url, {
    method: 'POST',
    credentials: 'include',
  });
  // 401 means the session is already gone, which is what logout wants.
  if (!res.ok && res.status !== 401) {
    throw new Error(await readErrorMessage(res, 'Sign out failed'));
  }
}

export async function authChangePassword(
  currentPassword: string,
  newPassword: string
): Promise<void> {
  const url = `${getBaseUrl()}/api/auth/change-password`;
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'include',
    body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
  });
  if (!res.ok) {
    throw new Error(await readErrorMessage(res, 'Password change failed'));
  }
}

// ---------------------------------------------------------------------------
// Perimeter
// ---------------------------------------------------------------------------

export async function getPerimeterStatus(): Promise<PerimeterStatus> {
  return fetchApi<PerimeterStatus>('/perimeter/status');
}

export async function getDeclaredPorts(): Promise<{ items: DeclaredPort[] }> {
  return fetchApi<{ items: DeclaredPort[] }>('/perimeter/declared-ports');
}

export async function addDeclaredPort(data: { port: number; transport?: string; label: string }): Promise<DeclaredPort> {
  return fetchApi<DeclaredPort>('/perimeter/declared-ports', {
    method: 'POST',
    body: JSON.stringify(data),
  });
}

export async function removeDeclaredPort(id: number): Promise<void> {
  return fetchApi<void>(`/perimeter/declared-ports/${id}`, {
    method: 'DELETE',
  });
}

export async function syncDeclaredPorts(): Promise<{ items: DeclaredPort[] }> {
  return fetchApi<{ items: DeclaredPort[] }>('/perimeter/declared-ports/sync', {
    method: 'POST',
  });
}

export async function getPerimeterScans(params: { page?: number; per_page?: number } = {}): Promise<PaginatedResponse<PerimeterScan>> {
  return fetchApi<PaginatedResponse<PerimeterScan>>(`/perimeter/scans${buildQuery(params)}`);
}

export async function triggerPerimeterScan(): Promise<PerimeterScan> {
  return fetchApi<PerimeterScan>('/perimeter/scan', { method: 'POST' });
}

export async function getCensysSnapshot(): Promise<CensysSnapshot | null> {
  return fetchApi<CensysSnapshot | null>('/perimeter/censys');
}

export async function refreshCensys(): Promise<CensysSnapshot> {
  return fetchApi<CensysSnapshot>('/perimeter/censys/refresh', { method: 'POST' });
}

export async function getBannerComparison(): Promise<{ items: BannerComparison[] }> {
  return fetchApi<{ items: BannerComparison[] }>('/perimeter/banners');
}

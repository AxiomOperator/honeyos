import { create } from 'zustand';
import {
  type Event,
  type SessionSummary,
  type Honeypot,
  type Alert,
  type Attacker,
  type CredentialsData,
  type DashboardSummary,
  type TimelinePoint,
  type NetworkScan,
  type SettingsResponse,
  type PerimeterStatus,
  type DeclaredPort,
  type CensysSnapshot,
  type Incident,
  type IncidentParams,
  type Breadcrumb,
  type SensorsResponse,
  getEvents,
  getIncidents,
  getBreadcrumbs,
  getSensors,
  getSessions,
  getHoneypots,
  getAlerts,
  getAttackers,
  getCredentials,
  getDashboardSummary,
  getDashboardTimeline,
  getNetworkScans,
  getSettings,
  getPerimeterStatus,
  getDeclaredPorts,
  getCensysSnapshot,
  setUnauthorizedHandler,
} from '@/lib/api';

// ---------------------------------------------------------------------------
// Request sequencing
// ---------------------------------------------------------------------------

const latestRequest: Record<string, number> = {};

/**
 * Start a request for a store slice. The returned function reports whether
 * this request is still the newest one for that slice; a response that
 * arrives after a newer request was started is stale and must be dropped,
 * otherwise a slow earlier response (e.g. the 6h timeline, or the results
 * for a half-typed search) overwrites the one the user is looking at.
 */
function beginRequest(slice: string): () => boolean {
  const id = (latestRequest[slice] ?? 0) + 1;
  latestRequest[slice] = id;
  return () => latestRequest[slice] === id;
}

function errorMessage(err: unknown, fallback: string): string {
  return err instanceof Error ? err.message : fallback;
}

export const DEFAULT_DASHBOARD_HOURS = 24;

// ---------------------------------------------------------------------------
// Store shape
// ---------------------------------------------------------------------------

interface HoneyStore {
  // Auth: set when any API call gets a 401, so AuthGate shows its sign-in
  // screen again instead of the page reloading.
  authRequired: boolean;
  setAuthRequired: (val: boolean) => void;

  // Read-only mode
  readOnly: boolean;
  setReadOnly: (val: boolean) => void;

  // Sidebar
  sidebarOpen: boolean;
  setSidebarOpen: (open: boolean) => void;
  toggleSidebar: () => void;

  // Attackers
  attackers: Attacker[];
  attackersTotal: number;
  attackersPage: number;
  attackersPages: number;
  attackersLoading: boolean;
  attackersError: string | null;
  fetchAttackers: (params?: Record<string, unknown>) => Promise<void>;

  // Credentials
  credentials: CredentialsData | null;
  credentialsLoading: boolean;
  credentialsError: string | null;
  fetchCredentials: (params?: Record<string, unknown>) => Promise<void>;

  // Events
  events: Event[];
  eventsTotal: number;
  eventsPage: number;
  eventsPages: number;
  eventsLoading: boolean;
  eventsError: string | null;
  fetchEvents: (params?: Record<string, unknown>) => Promise<void>;

  // Sessions
  sessions: SessionSummary[];
  sessionsTotal: number;
  sessionsPage: number;
  sessionsPages: number;
  sessionsLoading: boolean;
  sessionsError: string | null;
  fetchSessions: (params?: Record<string, unknown>) => Promise<void>;

  // Honeypots
  honeypots: Honeypot[];
  honeypotsLoading: boolean;
  honeypotsError: string | null;
  fetchHoneypots: () => Promise<void>;

  // Alerts
  alerts: Alert[];
  alertsLoading: boolean;
  alertsError: string | null;
  fetchAlerts: () => Promise<void>;

  // Dashboard
  dashboardHours: number;
  dashboardSummary: DashboardSummary | null;
  dashboardTimeline: TimelinePoint[];
  dashboardLoading: boolean;
  dashboardError: string | null;
  /**
   * Load the dashboard. With `hours` it also becomes the selected timeline
   * window; without it the currently selected window is reloaded.
   */
  fetchDashboard: (hours?: number) => Promise<void>;

  // Network
  networkScans: NetworkScan[];
  networkScansTotal: number;
  networkScansLoading: boolean;
  networkScansError: string | null;
  fetchNetworkScans: (params?: Record<string, unknown>) => Promise<void>;

  // Settings
  settings: SettingsResponse | null;
  settingsLoading: boolean;
  settingsError: string | null;
  fetchSettings: () => Promise<void>;

  // Perimeter
  perimeterStatus: PerimeterStatus | null;
  perimeterStatusLoading: boolean;
  declaredPorts: DeclaredPort[];
  declaredPortsLoading: boolean;
  censysSnapshot: CensysSnapshot | null;
  censysLoading: boolean;
  fetchPerimeterStatus: () => Promise<void>;
  fetchDeclaredPorts: () => Promise<void>;
  fetchCensysSnapshot: () => Promise<void>;

  // Incidents
  incidents: Incident[];
  incidentsTotal: number;
  incidentsPage: number;
  incidentsPages: number;
  incidentsLoading: boolean;
  incidentsError: string | null;
  fetchIncidents: (params?: IncidentParams) => Promise<void>;
  /** Open incidents, for the nav badge; null until first loaded. */
  openIncidentCount: number | null;
  fetchOpenIncidentCount: () => Promise<void>;

  // Breadcrumbs
  breadcrumbs: Breadcrumb[];
  breadcrumbsDefaultHost: string;
  breadcrumbsLoading: boolean;
  breadcrumbsError: string | null;
  fetchBreadcrumbs: () => Promise<void>;

  // Sensors
  sensors: SensorsResponse | null;
  sensorsLoading: boolean;
  sensorsError: string | null;
  fetchSensors: () => Promise<void>;
}

// ---------------------------------------------------------------------------
// Store implementation
// ---------------------------------------------------------------------------

export const useStore = create<HoneyStore>((set, get) => ({
  // Auth
  authRequired: false,
  setAuthRequired: (val) => set({ authRequired: val }),

  // Read-only mode
  readOnly: false,
  setReadOnly: (val) => set({ readOnly: val }),

  // Sidebar
  sidebarOpen: true,
  setSidebarOpen: (open) => set({ sidebarOpen: open }),
  toggleSidebar: () => set((s) => ({ sidebarOpen: !s.sidebarOpen })),

  // Attackers
  attackers: [],
  attackersTotal: 0,
  attackersPage: 1,
  attackersPages: 1,
  attackersLoading: false,
  attackersError: null,
  fetchAttackers: async (params = {}) => {
    const isCurrent = beginRequest('attackers');
    set({ attackersLoading: true, attackersError: null });
    try {
      const data = await getAttackers(params as Parameters<typeof getAttackers>[0]);
      if (!isCurrent()) return;
      set({
        attackers: data.items || [],
        attackersTotal: data.total || 0,
        attackersPage: data.page || 1,
        attackersPages: data.pages || 1,
        attackersLoading: false,
      });
    } catch (err) {
      if (!isCurrent()) return;
      set({
        attackersLoading: false,
        attackersError: errorMessage(err, 'Failed to fetch attackers'),
      });
    }
  },

  // Credentials
  credentials: null,
  credentialsLoading: false,
  credentialsError: null,
  fetchCredentials: async (params = {}) => {
    const isCurrent = beginRequest('credentials');
    set({ credentialsLoading: true, credentialsError: null });
    try {
      const data = await getCredentials(params as Parameters<typeof getCredentials>[0]);
      if (!isCurrent()) return;
      set({ credentials: data, credentialsLoading: false });
    } catch (err) {
      if (!isCurrent()) return;
      set({
        credentialsLoading: false,
        credentialsError: errorMessage(err, 'Failed to fetch credentials'),
      });
    }
  },

  // Events
  events: [],
  eventsTotal: 0,
  eventsPage: 1,
  eventsPages: 1,
  eventsLoading: false,
  eventsError: null,
  fetchEvents: async (params = {}) => {
    const isCurrent = beginRequest('events');
    set({ eventsLoading: true, eventsError: null });
    try {
      const data = await getEvents(params as Parameters<typeof getEvents>[0]);
      if (!isCurrent()) return;
      set({
        events: data.items || [],
        eventsTotal: data.total || 0,
        eventsPage: data.page || 1,
        eventsPages: data.pages || 1,
        eventsLoading: false,
      });
    } catch (err) {
      if (!isCurrent()) return;
      set({
        eventsLoading: false,
        eventsError: errorMessage(err, 'Failed to fetch events'),
      });
    }
  },

  // Sessions
  sessions: [],
  sessionsTotal: 0,
  sessionsPage: 1,
  sessionsPages: 1,
  sessionsLoading: false,
  sessionsError: null,
  fetchSessions: async (params = {}) => {
    const isCurrent = beginRequest('sessions');
    set({ sessionsLoading: true, sessionsError: null });
    try {
      const data = await getSessions(params as Parameters<typeof getSessions>[0]);
      if (!isCurrent()) return;
      set({
        sessions: data.items || [],
        sessionsTotal: data.total || 0,
        sessionsPage: data.page || 1,
        sessionsPages: data.pages || 1,
        sessionsLoading: false,
      });
    } catch (err) {
      if (!isCurrent()) return;
      set({
        sessionsLoading: false,
        sessionsError: errorMessage(err, 'Failed to fetch sessions'),
      });
    }
  },

  // Honeypots
  honeypots: [],
  honeypotsLoading: false,
  honeypotsError: null,
  fetchHoneypots: async () => {
    const isCurrent = beginRequest('honeypots');
    set({ honeypotsLoading: true, honeypotsError: null });
    try {
      const data = await getHoneypots();
      if (!isCurrent()) return;
      set({ honeypots: Array.isArray(data) ? data : [], honeypotsLoading: false });
    } catch (err) {
      if (!isCurrent()) return;
      set({
        honeypotsLoading: false,
        honeypotsError: errorMessage(err, 'Failed to fetch honeypots'),
      });
    }
  },

  // Alerts
  alerts: [],
  alertsLoading: false,
  alertsError: null,
  fetchAlerts: async () => {
    const isCurrent = beginRequest('alerts');
    set({ alertsLoading: true, alertsError: null });
    try {
      const data = await getAlerts();
      if (!isCurrent()) return;
      set({ alerts: Array.isArray(data) ? data : [], alertsLoading: false });
    } catch (err) {
      if (!isCurrent()) return;
      set({
        alertsLoading: false,
        alertsError: errorMessage(err, 'Failed to fetch alerts'),
      });
    }
  },

  // Dashboard
  dashboardHours: DEFAULT_DASHBOARD_HOURS,
  dashboardSummary: null,
  dashboardTimeline: [],
  dashboardLoading: false,
  dashboardError: null,
  fetchDashboard: async (hours) => {
    const timelineHours = hours ?? get().dashboardHours;
    const isCurrent = beginRequest('dashboard');
    set({ dashboardHours: timelineHours, dashboardLoading: true, dashboardError: null });
    try {
      const [summary, timeline] = await Promise.all([
        getDashboardSummary(timelineHours),
        getDashboardTimeline(timelineHours),
      ]);
      if (!isCurrent()) return;
      set({
        dashboardSummary: summary,
        dashboardTimeline: timeline,
        dashboardLoading: false,
      });
    } catch (err) {
      if (!isCurrent()) return;
      set({
        dashboardLoading: false,
        dashboardError: errorMessage(err, 'Failed to fetch dashboard'),
      });
    }
  },

  // Network
  networkScans: [],
  networkScansTotal: 0,
  networkScansLoading: false,
  networkScansError: null,
  fetchNetworkScans: async (params = {}) => {
    const isCurrent = beginRequest('networkScans');
    set({ networkScansLoading: true, networkScansError: null });
    try {
      const data = await getNetworkScans(params as Parameters<typeof getNetworkScans>[0]);
      if (!isCurrent()) return;
      set({
        networkScans: data.items || [],
        networkScansTotal: data.total || 0,
        networkScansLoading: false,
      });
    } catch (err) {
      if (!isCurrent()) return;
      set({
        networkScansLoading: false,
        networkScansError: errorMessage(err, 'Failed to fetch scans'),
      });
    }
  },

  // Settings
  settings: null,
  settingsLoading: false,
  settingsError: null,
  fetchSettings: async () => {
    const isCurrent = beginRequest('settings');
    set({ settingsLoading: true, settingsError: null });
    try {
      const data = await getSettings();
      if (!isCurrent()) return;
      set({ settings: data, settingsLoading: false });
    } catch (err) {
      if (!isCurrent()) return;
      set({
        settingsLoading: false,
        settingsError: errorMessage(err, 'Failed to fetch settings'),
      });
    }
  },

  // Perimeter
  perimeterStatus: null,
  perimeterStatusLoading: false,
  declaredPorts: [],
  declaredPortsLoading: false,
  censysSnapshot: null,
  censysLoading: false,
  fetchPerimeterStatus: async () => {
    const isCurrent = beginRequest('perimeterStatus');
    set({ perimeterStatusLoading: true });
    try {
      const data = await getPerimeterStatus();
      if (!isCurrent()) return;
      set({ perimeterStatus: data, perimeterStatusLoading: false });
    } catch {
      if (!isCurrent()) return;
      set({ perimeterStatusLoading: false });
    }
  },
  fetchDeclaredPorts: async () => {
    const isCurrent = beginRequest('declaredPorts');
    set({ declaredPortsLoading: true });
    try {
      const data = await getDeclaredPorts();
      if (!isCurrent()) return;
      set({ declaredPorts: data.items || [], declaredPortsLoading: false });
    } catch {
      if (!isCurrent()) return;
      set({ declaredPortsLoading: false });
    }
  },
  fetchCensysSnapshot: async () => {
    const isCurrent = beginRequest('censys');
    set({ censysLoading: true });
    try {
      const data = await getCensysSnapshot();
      if (!isCurrent()) return;
      set({ censysSnapshot: data, censysLoading: false });
    } catch {
      if (!isCurrent()) return;
      set({ censysLoading: false });
    }
  },

  // Incidents
  incidents: [],
  incidentsTotal: 0,
  incidentsPage: 1,
  incidentsPages: 1,
  incidentsLoading: false,
  incidentsError: null,
  fetchIncidents: async (params = {}) => {
    const isCurrent = beginRequest('incidents');
    set({ incidentsLoading: true, incidentsError: null });
    try {
      const data = await getIncidents(params);
      if (!isCurrent()) return;
      set({
        incidents: data.items || [],
        incidentsTotal: data.total || 0,
        incidentsPage: data.page || 1,
        incidentsPages: data.pages || 1,
        incidentsLoading: false,
      });
    } catch (err) {
      if (!isCurrent()) return;
      set({
        incidentsLoading: false,
        incidentsError: errorMessage(err, 'Failed to fetch incidents'),
      });
    }
  },
  openIncidentCount: null,
  fetchOpenIncidentCount: async () => {
    const isCurrent = beginRequest('openIncidentCount');
    try {
      const data = await getIncidents({ status: 'open', per_page: 1 });
      if (!isCurrent()) return;
      set({ openIncidentCount: data.total || 0 });
    } catch {
      // The badge is a convenience; the incidents page reports errors.
    }
  },

  // Breadcrumbs
  breadcrumbs: [],
  breadcrumbsDefaultHost: '',
  breadcrumbsLoading: false,
  breadcrumbsError: null,
  fetchBreadcrumbs: async () => {
    const isCurrent = beginRequest('breadcrumbs');
    set({ breadcrumbsLoading: true, breadcrumbsError: null });
    try {
      const data = await getBreadcrumbs();
      if (!isCurrent()) return;
      set({
        breadcrumbs: data.breadcrumbs || [],
        breadcrumbsDefaultHost: data.default_host || '',
        breadcrumbsLoading: false,
      });
    } catch (err) {
      if (!isCurrent()) return;
      set({
        breadcrumbsLoading: false,
        breadcrumbsError: errorMessage(err, 'Failed to fetch breadcrumbs'),
      });
    }
  },

  // Sensors
  sensors: null,
  sensorsLoading: false,
  sensorsError: null,
  fetchSensors: async () => {
    const isCurrent = beginRequest('sensors');
    set({ sensorsLoading: true, sensorsError: null });
    try {
      const data = await getSensors();
      if (!isCurrent()) return;
      set({ sensors: data, sensorsLoading: false });
    } catch (err) {
      if (!isCurrent()) return;
      set({
        sensorsLoading: false,
        sensorsError: errorMessage(err, 'Failed to fetch sensors'),
      });
    }
  },
}));

// Any 401 from the API sends the user back to AuthGate's sign-in screen.
setUnauthorizedHandler(() => useStore.getState().setAuthRequired(true));

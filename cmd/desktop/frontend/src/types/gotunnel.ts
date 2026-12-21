export type SessionKind = 'tunnel' | 'forward' | 'share' | 'connect';

export type SessionState =
  | 'connecting'
  | 'connected'
  | 'reconnecting'
  | 'stopped'
  | 'error';

export type NavTab =
  | 'tunnels'
  | 'forward'
  | 'connect'
  | 'share'
  | 'logs'
  | 'settings';

export interface SessionStatus {
  id: string;
  kind: SessionKind;
  state: SessionState;
  detail: string;
  startedAt: number;
}

export interface AuthStatus {
  authenticated: boolean;
  serverUrl: string;
  tokenPrefix: string;
}

export interface TunnelRouteDetail {
  hostname: string;
  target: string;
  mode: string;
}

export interface ConfigSummary {
  name: string;
  tunnels: TunnelRouteDetail[];
  status: SessionStatus;
}

export interface ForwardPreset {
  id: string;
  label: string;
  hostname: string;
  remotePort: number;
  localPort: number;
}

export interface AppState {
  serverUrl: string;
  theme: 'light' | 'dark';
  minimizeToTray: boolean;
  lastShareName: string;
  lastShareCidrs: string[] | null;
  lastConnectShare: string;
  lastConnectListen: string;
  lastConnectMode: 'proxy' | 'tun';
  lastConnectRoutes: string[] | null;
  lastConnectDns: boolean;
  forwardPresets: ForwardPreset[] | null;
}

export interface TUNStatus {
  ready: boolean;
  note: string;
}

export interface UpdateInfo {
  currentVersion: string;
  latestVersion: string;
  updateAvailable: boolean;
  downloadUrl: string;
}

export interface LogEntry {
  id: number;
  timestamp: string;
  level: string;
  source: string;
  message: string;
}

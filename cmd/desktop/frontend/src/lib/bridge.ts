import type {
  AppState,
  AuthStatus,
  ConfigSummary,
  ForwardPreset,
  LogEntry,
  SessionStatus,
  TUNStatus,
  UpdateInfo,
} from '../types/gotunnel';

interface WailsAppBindings {
  GetAuthStatus(): Promise<AuthStatus>;
  LoginWithPassword(
    serverURL: string,
    username: string,
    password: string
  ): Promise<void>;
  LoginWithToken(serverURL: string, token: string): Promise<void>;
  Logout(): Promise<void>;
  GetState(): Promise<AppState>;
  SavePreferences(theme: string, minimizeToTray: boolean): Promise<void>;
  UpdateServerURL(serverURL: string): Promise<void>;
  GetVersion(): Promise<string>;
  QuitApp(): Promise<void>;
  OpenExternal(targetURL: string): Promise<void>;
  OpenWebUIDashboard(): Promise<void>;
  ListConfigs(): Promise<ConfigSummary[]>;
  StartTunnel(configName: string): Promise<void>;
  StopTunnel(configName: string): Promise<void>;
  ListTunnelStatuses(): Promise<SessionStatus[]>;
  SaveForwardPreset(preset: ForwardPreset): Promise<ForwardPreset>;
  DeleteForwardPreset(id: string): Promise<void>;
  StartForward(id: string): Promise<void>;
  StopForward(id: string): Promise<void>;
  ListForwardStatuses(): Promise<SessionStatus[]>;
  StartShare(shareName: string, cidrs: string[]): Promise<void>;
  StopShare(): Promise<void>;
  GetShareStatus(): Promise<SessionStatus>;
  StartConnectProxy(shareName: string, listenAddr: string): Promise<void>;
  StartConnectTUN(
    shareName: string,
    routes: string[],
    enableDNS: boolean
  ): Promise<void>;
  GetTUNStatus(): Promise<TUNStatus>;
  StopConnect(): Promise<void>;
  GetConnectStatus(): Promise<SessionStatus>;
  GetLogs(): Promise<LogEntry[]>;
  ClearLogs(): Promise<void>;
  CheckForUpdate(): Promise<UpdateInfo>;
  ExportDiagnostics(): Promise<string>;
  DownloadWintun(): Promise<string>;
  DisconnectAll(): Promise<void>;
}

interface WailsRuntime {
  EventsOn(eventName: string, callback: (data: unknown) => void): () => void;
}

declare global {
  interface Window {
    go?: {
      main?: {
        App?: WailsAppBindings;
      };
    };
    runtime?: WailsRuntime;
  }
}

function getApp(): WailsAppBindings {
  const app = window.go?.main?.App;
  if (!app) {
    throw new Error('Wails backend bridge is not available');
  }
  return app;
}

export const isWailsRuntime = (): boolean => Boolean(window.go?.main?.App);

export const api: WailsAppBindings = {
  GetAuthStatus: () => getApp().GetAuthStatus(),
  LoginWithPassword: (serverURL, username, password) =>
    getApp().LoginWithPassword(serverURL, username, password),
  LoginWithToken: (serverURL, token) => getApp().LoginWithToken(serverURL, token),
  Logout: () => getApp().Logout(),
  GetState: () => getApp().GetState(),
  SavePreferences: (theme, minimizeToTray) =>
    getApp().SavePreferences(theme, minimizeToTray),
  UpdateServerURL: (serverURL) => getApp().UpdateServerURL(serverURL),
  GetVersion: () => getApp().GetVersion(),
  QuitApp: () => getApp().QuitApp(),
  OpenExternal: (targetURL) => getApp().OpenExternal(targetURL),
  OpenWebUIDashboard: () => getApp().OpenWebUIDashboard(),
  ListConfigs: () => getApp().ListConfigs(),
  StartTunnel: (configName) => getApp().StartTunnel(configName),
  StopTunnel: (configName) => getApp().StopTunnel(configName),
  ListTunnelStatuses: () => getApp().ListTunnelStatuses(),
  SaveForwardPreset: (preset) => getApp().SaveForwardPreset(preset),
  DeleteForwardPreset: (id) => getApp().DeleteForwardPreset(id),
  StartForward: (id) => getApp().StartForward(id),
  StopForward: (id) => getApp().StopForward(id),
  ListForwardStatuses: () => getApp().ListForwardStatuses(),
  StartShare: (shareName, cidrs) => getApp().StartShare(shareName, cidrs),
  StopShare: () => getApp().StopShare(),
  GetShareStatus: () => getApp().GetShareStatus(),
  StartConnectProxy: (shareName, listenAddr) =>
    getApp().StartConnectProxy(shareName, listenAddr),
  StartConnectTUN: (shareName, routes, enableDNS) =>
    getApp().StartConnectTUN(shareName, routes, enableDNS),
  GetTUNStatus: () => getApp().GetTUNStatus(),
  StopConnect: () => getApp().StopConnect(),
  GetConnectStatus: () => getApp().GetConnectStatus(),
  GetLogs: () => getApp().GetLogs(),
  ClearLogs: () => getApp().ClearLogs(),
  CheckForUpdate: () => getApp().CheckForUpdate(),
  ExportDiagnostics: () => getApp().ExportDiagnostics(),
  DownloadWintun: () => getApp().DownloadWintun(),
  DisconnectAll: () => getApp().DisconnectAll(),
};

export function onEvent<T>(name: string, cb: (payload: T) => void): () => void {
  if (!window.runtime?.EventsOn) {
    return () => {};
  }
  return window.runtime.EventsOn(name, (data) => cb(data as T));
}

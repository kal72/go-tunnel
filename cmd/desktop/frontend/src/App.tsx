import { useCallback, useEffect, useState } from 'react';
import { ConnectView } from './components/ConnectView';
import { ForwardView } from './components/ForwardView';
import { LogDrawer } from './components/LogDrawer';
import { LoginView } from './components/LoginView';
import { SettingsView } from './components/SettingsView';
import { ShareView } from './components/ShareView';
import { Sidebar } from './components/Sidebar';
import { TunnelsView } from './components/TunnelsView';
import { api, isWailsRuntime, onEvent } from './lib/bridge';
import type {
  AppState,
  AuthStatus,
  ConfigSummary,
  ForwardPreset,
  LogEntry,
  NavTab,
  SessionStatus,
} from './types/gotunnel';

const stoppedStatus = (id: string, kind: SessionStatus['kind']): SessionStatus => ({
  id,
  kind,
  state: 'stopped',
  detail: '',
  startedAt: 0,
});

const defaultState: AppState = {
  serverUrl: '',
  theme: 'light',
  minimizeToTray: false,
  lastShareName: '',
  lastShareCidrs: [],
  lastConnectShare: '',
  lastConnectListen: '127.0.0.1:1080',
  lastConnectMode: 'proxy',
  lastConnectRoutes: [],
  lastConnectDns: true,
  forwardPresets: [],
};

const isRunning = (s?: SessionStatus) =>
  s?.state === 'connected' ||
  s?.state === 'connecting' ||
  s?.state === 'reconnecting';

export default function App() {
  const [ready, setReady] = useState(false);
  const [activeTab, setActiveTab] = useState<NavTab>('tunnels');
  const [auth, setAuth] = useState<AuthStatus>({
    authenticated: false,
    serverUrl: '',
    tokenPrefix: '',
  });
  const [authNotice, setAuthNotice] = useState('');
  const [appState, setAppState] = useState<AppState>(defaultState);
  const [version, setVersion] = useState('dev');
  const [configs, setConfigs] = useState<ConfigSummary[]>([]);
  const [configsLoading, setConfigsLoading] = useState(false);
  const [configsError, setConfigsError] = useState('');
  const [tunnelStatuses, setTunnelStatuses] = useState<Record<string, SessionStatus>>({});
  const [forwardStatuses, setForwardStatuses] = useState<Record<string, SessionStatus>>({});
  const [shareStatus, setShareStatus] = useState<SessionStatus>(
    stoppedStatus('default-share', 'share')
  );
  const [connectStatus, setConnectStatus] = useState<SessionStatus>(
    stoppedStatus('default-connect', 'connect')
  );
  const [logs, setLogs] = useState<LogEntry[]>([]);

  const applyTheme = useCallback((theme: 'light' | 'dark') => {
    document.documentElement.classList.toggle('dark', theme === 'dark');
  }, []);

  const refreshConfigs = useCallback(async () => {
    if (!isWailsRuntime()) return;
    setConfigsLoading(true);
    setConfigsError('');
    try {
      const list = await api.ListConfigs();
      setConfigs(list ?? []);
      const statusMap: Record<string, SessionStatus> = {};
      for (const item of list ?? []) {
        statusMap[item.name] = item.status;
      }
      setTunnelStatuses((prev) => ({ ...prev, ...statusMap }));
    } catch (err) {
      setConfigsError(err instanceof Error ? err.message : String(err));
    } finally {
      setConfigsLoading(false);
    }
  }, []);

  const hydrate = useCallback(async () => {
    if (!isWailsRuntime()) {
      setReady(true);
      return;
    }
    const [a, st, v, l, sh, cn, fwds] = await Promise.all([
      api.GetAuthStatus(),
      api.GetState(),
      api.GetVersion(),
      api.GetLogs(),
      api.GetShareStatus(),
      api.GetConnectStatus(),
      api.ListForwardStatuses(),
    ]);
    setAuth(a);
    setAppState(st);
    setVersion(v);
    setLogs(l ?? []);
    setShareStatus(sh);
    setConnectStatus(cn);
    const fMap: Record<string, SessionStatus> = {};
    for (const s of fwds ?? []) fMap[s.id] = s;
    setForwardStatuses(fMap);
    applyTheme(st.theme);
    setReady(true);
    if (a.authenticated) {
      void refreshConfigs();
    }
  }, [applyTheme, refreshConfigs]);

  useEffect(() => {
    void hydrate();
  }, [hydrate]);

  useEffect(() => {
    const offLog = onEvent<LogEntry>('log:entry', (entry) => {
      setLogs((prev) => {
        const next = [...prev, entry];
        return next.length > 500 ? next.slice(next.length - 500) : next;
      });
    });

    const offSession = onEvent<SessionStatus>('session:update', (status) => {
      if (status.kind === 'tunnel') {
        setTunnelStatuses((prev) => ({ ...prev, [status.id]: status }));
      } else if (status.kind === 'forward') {
        setForwardStatuses((prev) => ({ ...prev, [status.id]: status }));
      } else if (status.kind === 'share') {
        setShareStatus(status);
      } else if (status.kind === 'connect') {
        setConnectStatus(status);
      }
    });

    const offNav = onEvent<NavTab>('nav:select', (tab) => {
      if (tab) setActiveTab(tab);
    });

    const offUnauthorized = onEvent<string>('auth:unauthorized', (reason) => {
      setConfigs([]);
      setConfigsError('');
      setTunnelStatuses({});
      setForwardStatuses({});
      setShareStatus(stoppedStatus('default-share', 'share'));
      setConnectStatus(stoppedStatus('default-connect', 'connect'));
      setAuth((prev) => ({
        ...prev,
        authenticated: false,
        tokenPrefix: '',
      }));
      setAuthNotice(
        reason || 'Your session has expired or is unauthorized. Please sign in again.'
      );
    });

    return () => {
      offLog();
      offSession();
      offNav();
      offUnauthorized();
    };
  }, []);

  const handleThemeChange = async (theme: 'light' | 'dark') => {
    setAppState((prev) => ({ ...prev, theme }));
    applyTheme(theme);
    if (isWailsRuntime()) {
      await api.SavePreferences(theme, appState.minimizeToTray);
    }
  };

  const handleClearLogs = async () => {
    setLogs([]);
    if (isWailsRuntime()) {
      await api.ClearLogs();
    }
  };

  const handlePresetsChange = (presets: ForwardPreset[]) => {
    setAppState((prev) => ({ ...prev, forwardPresets: presets }));
  };

  if (!ready) {
    return (
      <div className="h-full flex items-center justify-center bg-slate-50 dark:bg-[#0b1120] text-sm text-slate-500">
        Loading GoTunnel...
      </div>
    );
  }

  const isDev = version === 'dev';

  if (!auth.authenticated) {
    return (
      <LoginView
        defaultServerUrl={appState.serverUrl}
        isDev={isDev}
        notice={authNotice}
        onSuccess={() => {
          setAuthNotice('');
          void hydrate();
        }}
      />
    );
  }

  const activeTunnels = Object.values(tunnelStatuses).filter(isRunning).length;
  const activeForwards = Object.values(forwardStatuses).filter(isRunning).length;

  return (
    <div className="h-full flex bg-slate-50 dark:bg-[#0b1120] text-slate-600 dark:text-slate-300">
      <Sidebar
        activeTab={activeTab}
        onSelect={setActiveTab}
        activeTunnels={activeTunnels}
        activeForwards={activeForwards}
        connectState={connectStatus.state}
        shareState={shareStatus.state}
        serverUrl={appState.serverUrl}
        isDev={isDev}
      />

      <div className="flex-1 min-w-0 flex flex-col gt-bg-grid">
        <main className="flex-1 min-h-0 overflow-y-auto gt-scroll p-6">
          {activeTab === 'tunnels' ? (
            <TunnelsView
              configs={configs}
              statuses={tunnelStatuses}
              loading={configsLoading}
              error={configsError}
              onRefresh={() => void refreshConfigs()}
            />
          ) : null}

          {activeTab === 'forward' ? (
            <ForwardView
              presets={appState.forwardPresets ?? []}
              statuses={forwardStatuses}
              onPresetsChange={handlePresetsChange}
            />
          ) : null}

          {activeTab === 'connect' ? (
            <ConnectView
              defaultShareName={appState.lastConnectShare}
              defaultListenAddr={appState.lastConnectListen}
              defaultMode={appState.lastConnectMode}
              defaultRoutes={appState.lastConnectRoutes ?? []}
              defaultDns={appState.lastConnectDns}
              status={connectStatus}
            />
          ) : null}

          {activeTab === 'share' ? (
            <ShareView
              defaultShareName={appState.lastShareName}
              defaultCidrs={appState.lastShareCidrs ?? []}
              status={shareStatus}
            />
          ) : null}

          {activeTab === 'logs' ? (
            <LogDrawer logs={logs} fullPage onClear={() => void handleClearLogs()} />
          ) : null}

          {activeTab === 'settings' ? (
            <SettingsView
              auth={auth}
              appState={appState}
              version={version}
              onThemeChange={(t) => void handleThemeChange(t)}
              onServerUrlSaved={(url) =>
                setAppState((prev) => ({ ...prev, serverUrl: url }))
              }
              onLoggedOut={() => {
                setConfigs([]);
                setTunnelStatuses({});
                setForwardStatuses({});
                setShareStatus(stoppedStatus('default-share', 'share'));
                setConnectStatus(stoppedStatus('default-connect', 'connect'));
                setAuth((prev) => ({ ...prev, authenticated: false }));
              }}
            />
          ) : null}
        </main>

        {activeTab !== 'logs' ? (
          <LogDrawer logs={logs} onClear={() => void handleClearLogs()} />
        ) : null}
      </div>
    </div>
  );
}

import { useEffect, useState, type KeyboardEvent } from 'react';
import { Play, Plus, Shield, Square, X } from 'lucide-react';
import { api, isWailsRuntime } from '../lib/bridge';
import type { SessionStatus, TUNStatus } from '../types/gotunnel';
import { CopyButton } from './CopyButton';
import { StatusBadge } from './StatusBadge';

interface ConnectViewProps {
  defaultShareName: string;
  defaultListenAddr: string;
  defaultMode: 'proxy' | 'tun';
  defaultRoutes: string[];
  defaultDns: boolean;
  status: SessionStatus;
}

export function ConnectView({
  defaultShareName,
  defaultListenAddr,
  defaultMode,
  defaultRoutes,
  defaultDns,
  status,
}: ConnectViewProps) {
  const [mode, setMode] = useState<'proxy' | 'tun'>(defaultMode || 'proxy');
  const [shareName, setShareName] = useState(defaultShareName || '');
  const [listenAddr, setListenAddr] = useState(
    defaultListenAddr || '127.0.0.1:1080'
  );
  const [fullExit, setFullExit] = useState(
    defaultRoutes.length === 0 || defaultRoutes.includes('0.0.0.0/0')
  );
  const [routes, setRoutes] = useState<string[]>(
    defaultRoutes.filter((r) => r !== '0.0.0.0/0')
  );
  const [routeInput, setRouteInput] = useState('');
  const [enableDns, setEnableDns] = useState(defaultDns);
  const [tunStatus, setTunStatus] = useState<TUNStatus>({
    ready: true,
    note: '',
  });
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!isWailsRuntime()) return;
    api
      .GetTUNStatus()
      .then((res) => setTunStatus(res))
      .catch(() => {});
  }, []);

  const running =
    status.state === 'connected' ||
    status.state === 'connecting' ||
    status.state === 'reconnecting';

  const addRoute = () => {
    const val = routeInput.trim();
    if (!val || routes.includes(val)) return;
    setRoutes([...routes, val]);
    setRouteInput('');
  };

  const handleRouteKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      addRoute();
    }
  };

  const handleToggle = async () => {
    setError('');
    setBusy(true);
    try {
      if (running) {
        await api.StopConnect();
      } else if (mode === 'proxy') {
        await api.StartConnectProxy(shareName, listenAddr);
      } else {
        const selectedRoutes = fullExit ? ['0.0.0.0/0'] : routes;
        await api.StartConnectTUN(shareName, selectedRoutes, enableDns);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const curlSnippet = `curl --socks5-hostname ${listenAddr} https://internal.office.local`;
  const envSnippet = `export HTTP_PROXY=http://${listenAddr} HTTPS_PROXY=http://${listenAddr}`;

  const canConnect =
    running ||
    (shareName.trim().length > 0 &&
      (mode === 'proxy' ||
        (tunStatus.ready && (fullExit || routes.length > 0))));

  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-extrabold text-slate-900 dark:text-white tracking-tight">
            Connect Host
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Access a remote host&apos;s internal IPs, split-horizon domains, or internet exit.
          </p>
        </div>
        <StatusBadge state={status.state} />
      </div>

      {/* Mode Switch */}
      <div className="inline-flex p-1 rounded-xl bg-slate-200/70 dark:bg-slate-800">
        <button
          type="button"
          disabled={running}
          onClick={() => {
            setMode('proxy');
            setError('');
          }}
          className={`px-4 py-1.5 rounded-lg text-xs font-semibold transition disabled:opacity-60 ${
            mode === 'proxy'
              ? 'bg-white dark:bg-slate-900 text-blue-600 dark:text-blue-400 shadow-xs'
              : 'text-slate-600 dark:text-slate-400'
          }`}
        >
          Proxy Mode (No Admin)
        </button>
        <button
          type="button"
          disabled={running}
          onClick={() => {
            setMode('tun');
            setError('');
          }}
          className={`px-4 py-1.5 rounded-lg text-xs font-semibold transition flex items-center gap-1.5 disabled:opacity-60 ${
            mode === 'tun'
              ? 'bg-white dark:bg-slate-900 text-blue-600 dark:text-blue-400 shadow-xs'
              : 'text-slate-600 dark:text-slate-400'
          }`}
        >
          <Shield className="w-3.5 h-3.5" />
          TUN VPN (Transparent L3)
        </button>
      </div>

      <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 shadow-xs p-5 space-y-4">
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5">
              Share Name
            </label>
            <input
              type="text"
              value={shareName}
              disabled={running}
              onChange={(e) => setShareName(e.target.value)}
              placeholder="office-lan"
              className="w-full px-3 py-2 text-sm font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 text-slate-900 dark:text-white disabled:opacity-60 focus:border-blue-500 focus:outline-none"
            />
          </div>

          {mode === 'proxy' ? (
            <div>
              <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5">
                Local Proxy Address (SOCKS5 + HTTP)
              </label>
              <input
                type="text"
                value={listenAddr}
                disabled={running}
                onChange={(e) => setListenAddr(e.target.value)}
                placeholder="127.0.0.1:1080"
                className="w-full px-3 py-2 text-sm font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 text-slate-900 dark:text-white disabled:opacity-60 focus:border-blue-500 focus:outline-none"
              />
            </div>
          ) : (
            <div className="flex items-end">
              <div
                className={`w-full p-2.5 rounded-lg border text-[11px] leading-snug ${
                  tunStatus.ready
                    ? 'bg-blue-50/70 border-blue-200 text-blue-800 dark:bg-blue-500/10 dark:border-blue-500/30 dark:text-blue-200'
                    : 'bg-amber-50 border-amber-200 text-amber-800 dark:bg-amber-500/10 dark:border-amber-500/30 dark:text-amber-200'
                }`}
              >
                {tunStatus.note ||
                  'Prompts once for administrator permission to create the virtual TUN interface.'}
              </div>
            </div>
          )}
        </div>

        {mode === 'tun' ? (
          <div className="space-y-4 pt-2 border-t border-slate-100 dark:border-slate-800">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <button
                type="button"
                disabled={running}
                onClick={() => setFullExit(true)}
                className={`text-left p-3.5 rounded-xl border transition disabled:opacity-60 ${
                  fullExit
                    ? 'border-blue-300 bg-blue-50/70 dark:bg-blue-500/15 dark:border-blue-500/40'
                    : 'border-slate-200 bg-slate-50/60 dark:border-slate-700 dark:bg-slate-800/60'
                }`}
              >
                <div className="text-xs font-bold text-slate-900 dark:text-white">
                  Full Exit Node (<code className="font-mono">0.0.0.0/0</code>)
                </div>
                <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                  Route all LAN and internet traffic transparently through the share host.
                </p>
              </button>
              <button
                type="button"
                disabled={running}
                onClick={() => setFullExit(false)}
                className={`text-left p-3.5 rounded-xl border transition disabled:opacity-60 ${
                  !fullExit
                    ? 'border-blue-300 bg-blue-50/70 dark:bg-blue-500/15 dark:border-blue-500/40'
                    : 'border-slate-200 bg-slate-50/60 dark:border-slate-700 dark:bg-slate-800/60'
                }`}
              >
                <div className="text-xs font-bold text-slate-900 dark:text-white">
                  Split-Tunnel Subnets
                </div>
                <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                  Route only specified private CIDRs (e.g. <code className="font-mono">192.168.1.0/24</code>).
                </p>
              </button>
            </div>

            {!fullExit ? (
              <div className="space-y-2">
                <div className="flex items-center gap-2 max-w-md">
                  <input
                    type="text"
                    value={routeInput}
                    disabled={running}
                    onChange={(e) => setRouteInput(e.target.value)}
                    onKeyDown={handleRouteKeyDown}
                    placeholder="192.168.1.0/24"
                    className="flex-1 px-3 py-1.5 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 text-slate-900 dark:text-white focus:border-blue-500 focus:outline-none"
                  />
                  <button
                    type="button"
                    disabled={running}
                    onClick={addRoute}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg text-xs font-semibold border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-700 dark:text-slate-200 hover:bg-slate-50 disabled:opacity-60"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    Add
                  </button>
                </div>
                {routes.length > 0 ? (
                  <div className="flex flex-wrap gap-1.5">
                    {routes.map((r) => (
                      <span
                        key={r}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-mono font-medium bg-blue-50 text-blue-700 border border-blue-200 dark:bg-blue-500/15 dark:text-blue-300 dark:border-blue-500/30"
                      >
                        {r}
                        {!running ? (
                          <button
                            type="button"
                            onClick={() => setRoutes(routes.filter((x) => x !== r))}
                            className="hover:text-rose-600"
                          >
                            <X className="w-3 h-3" />
                          </button>
                        ) : null}
                      </span>
                    ))}
                  </div>
                ) : (
                  <p className="text-[11px] text-amber-600 dark:text-amber-400">
                    Add at least one CIDR route or select Full Exit Node.
                  </p>
                )}
              </div>
            ) : null}

            <div className="flex items-center justify-between pt-1">
              <div>
                <div className="text-xs font-bold text-slate-900 dark:text-white">
                  Forward Remote LAN DNS
                </div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400">
                  Resolve internal LAN domains via the share host&apos;s DNS resolver (restored on disconnect).
                </div>
              </div>
              <button
                type="button"
                disabled={running}
                onClick={() => setEnableDns(!enableDns)}
                className={`w-11 h-6 rounded-full transition relative disabled:opacity-60 ${
                  enableDns ? 'bg-blue-600' : 'bg-slate-300 dark:bg-slate-700'
                }`}
                aria-pressed={enableDns}
              >
                <span
                  className={`absolute top-0.5 w-5 h-5 rounded-full bg-white shadow transition-transform ${
                    enableDns ? 'left-5' : 'left-0.5'
                  }`}
                />
              </button>
            </div>
          </div>
        ) : null}

        {status.detail && status.state !== 'stopped' && status.state !== 'error' ? (
          <div className="p-3 rounded-lg bg-emerald-50 dark:bg-emerald-500/15 border border-emerald-200 dark:border-emerald-500/30 text-xs text-emerald-800 dark:text-emerald-300 font-mono">
            {status.detail}
          </div>
        ) : null}

        {error || (status.state === 'error' && status.detail) ? (
          <div className="p-3 rounded-lg bg-rose-50 dark:bg-rose-500/15 border border-rose-200 dark:border-rose-500/30 text-xs text-rose-700 dark:text-rose-300">
            {error || status.detail}
          </div>
        ) : null}

        <button
          type="button"
          disabled={busy || !canConnect}
          onClick={handleToggle}
          className={`inline-flex items-center gap-2 px-5 py-2.5 rounded-lg text-sm font-semibold transition disabled:opacity-60 ${
            running
              ? 'bg-rose-600 hover:bg-rose-700 text-white'
              : 'bg-blue-600 hover:bg-blue-700 text-white shadow-sm shadow-blue-600/30'
          }`}
        >
          {running ? (
            <>
              <Square className="w-3.5 h-3.5 fill-current" />
              Disconnect
            </>
          ) : (
            <>
              <Play className="w-3.5 h-3.5 fill-current" />
              {mode === 'proxy' ? 'Connect Proxy' : 'Connect TUN VPN'}
            </>
          )}
        </button>

        {mode === 'proxy' ? (
          <div className="pt-4 border-t border-slate-100 dark:border-slate-800 space-y-2.5">
            <div className="text-xs font-semibold text-slate-600 dark:text-slate-300">
              Quick Usage Snippets
            </div>
            <div className="flex items-center justify-between gap-2 p-2.5 rounded-lg bg-slate-50 dark:bg-slate-800 border border-slate-200 dark:border-slate-700">
              <code className="text-[11px] font-mono text-slate-800 dark:text-slate-200 truncate">
                {curlSnippet}
              </code>
              <CopyButton value={curlSnippet} />
            </div>
            <div className="flex items-center justify-between gap-2 p-2.5 rounded-lg bg-slate-50 dark:bg-slate-800 border border-slate-200 dark:border-slate-700">
              <code className="text-[11px] font-mono text-slate-800 dark:text-slate-200 truncate">
                {envSnippet}
              </code>
              <CopyButton value={envSnippet} />
            </div>
          </div>
        ) : null}
      </div>
    </div>
  );
}

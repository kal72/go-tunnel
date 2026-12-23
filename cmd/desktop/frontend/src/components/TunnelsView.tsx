import { useState } from 'react';
import {
  ArrowRight,
  ExternalLink,
  Play,
  RefreshCw,
  Search,
  Square,
} from 'lucide-react';
import { api } from '../lib/bridge';
import type { ConfigSummary, SessionStatus } from '../types/gotunnel';
import { CopyButton } from './CopyButton';
import { StatusBadge } from './StatusBadge';

interface TunnelsViewProps {
  configs: ConfigSummary[];
  statuses: Record<string, SessionStatus>;
  loading: boolean;
  error: string;
  serverUrl: string;
  isDev: boolean;
  onRefresh: () => void;
}

const modeBadge = (mode: string) => {
  switch (mode) {
    case 'https':
      return 'bg-indigo-50 text-indigo-700 border-indigo-200 dark:bg-indigo-500/15 dark:text-indigo-300 dark:border-indigo-500/30';
    case 'tcp':
      return 'bg-cyan-50 text-cyan-700 border-cyan-200 dark:bg-cyan-500/15 dark:text-cyan-300 dark:border-cyan-500/30';
    case 'minecraft-proxy':
      return 'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-500/15 dark:text-emerald-300 dark:border-emerald-500/30';
    default:
      return 'bg-blue-50 text-blue-700 border-blue-200 dark:bg-blue-500/15 dark:text-blue-300 dark:border-blue-500/30';
  }
};

export function TunnelsView({
  configs,
  statuses,
  loading,
  error,
  serverUrl,
  isDev,
  onRefresh,
}: TunnelsViewProps) {
  const [query, setQuery] = useState('');
  const [busyName, setBusyName] = useState<string | null>(null);
  const [actionError, setActionError] = useState('');

  const filtered = configs.filter((cfg) => {
    const q = query.trim().toLowerCase();
    if (!q) return true;
    return (
      cfg.name.toLowerCase().includes(q) ||
      cfg.tunnels?.some(
        (t) =>
          t.hostname.toLowerCase().includes(q) ||
          t.target.toLowerCase().includes(q)
      )
    );
  });

  const toggleTunnel = async (name: string, running: boolean) => {
    setActionError('');
    setBusyName(name);
    try {
      if (running) {
        await api.StopTunnel(name);
      } else {
        await api.StartTunnel(name);
      }
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyName(null);
    }
  };

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-extrabold text-slate-900 dark:text-white tracking-tight">
            Public Tunnels
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Run multiple remote configurations in parallel over Yamux TLS.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onRefresh}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-700 disabled:opacity-60 transition"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Sync
          </button>
          {isDev && serverUrl ? (
            <button
              type="button"
              onClick={() => api.OpenExternal(`${serverUrl}/configs`)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-blue-600 hover:bg-blue-700 text-white shadow-xs transition"
            >
              <ExternalLink className="w-3.5 h-3.5" />
              Manage in Web UI
            </button>
          ) : null}
        </div>
      </div>

      {/* Search */}
      <div className="relative max-w-sm">
        <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
        <input
          type="search"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Filter configs or hostnames..."
          className="w-full pl-9 pr-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-white focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
        />
      </div>

      {error || actionError ? (
        <div className="p-3 rounded-xl bg-rose-50 dark:bg-rose-500/15 border border-rose-200 dark:border-rose-500/30 text-xs text-rose-700 dark:text-rose-300">
          {actionError || error}
        </div>
      ) : null}

      {/* Config Cards */}
      {filtered.length === 0 ? (
        <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 p-10 text-center">
          <p className="text-sm font-semibold text-slate-700 dark:text-slate-200">
            {loading ? 'Loading configurations...' : 'No tunnel configurations found'}
          </p>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Create a configuration in the Web UI, then click Sync.
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-3">
          {filtered.map((cfg) => {
            const live = statuses[cfg.name] ?? cfg.status;
            const running =
              live.state === 'connected' ||
              live.state === 'connecting' ||
              live.state === 'reconnecting';
            return (
              <div
                key={cfg.name}
                className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 shadow-xs p-4 space-y-3"
              >
                <div className="flex items-center justify-between gap-3">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <h3 className="text-sm font-bold text-slate-900 dark:text-white truncate">
                      {cfg.name}
                    </h3>
                    <StatusBadge state={live.state} />
                  </div>
                  <button
                    type="button"
                    disabled={busyName === cfg.name}
                    onClick={() => toggleTunnel(cfg.name, running)}
                    className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-semibold transition disabled:opacity-60 ${
                      running
                        ? 'bg-rose-50 hover:bg-rose-100 text-rose-700 border border-rose-200 dark:bg-rose-500/15 dark:hover:bg-rose-500/25 dark:text-rose-300 dark:border-rose-500/30'
                        : 'bg-blue-600 hover:bg-blue-700 text-white shadow-xs'
                    }`}
                  >
                    {running ? (
                      <>
                        <Square className="w-3 h-3 fill-current" />
                        Stop
                      </>
                    ) : (
                      <>
                        <Play className="w-3 h-3 fill-current" />
                        Start
                      </>
                    )}
                  </button>
                </div>

                {live.detail && live.state !== 'stopped' ? (
                  <p
                    className={`text-[11px] font-mono ${
                      live.state === 'error'
                        ? 'text-rose-600 dark:text-rose-400'
                        : 'text-slate-500 dark:text-slate-400'
                    }`}
                  >
                    {live.detail}
                  </p>
                ) : null}

                {cfg.tunnels && cfg.tunnels.length > 0 ? (
                  <div className="space-y-1.5 pt-1 border-t border-slate-100 dark:border-slate-800">
                    {cfg.tunnels.map((t) => {
                      const isWeb = t.mode === 'http' || t.mode === 'https';
                      const publicUrl = isWeb
                        ? `https://${t.hostname}`
                        : t.hostname;
                      return (
                        <div
                          key={`${t.hostname}-${t.target}`}
                          className="flex flex-wrap items-center justify-between gap-2 text-xs py-1"
                        >
                          <div className="flex items-center gap-2 min-w-0">
                            <span
                              className={`px-2 py-0.5 rounded font-mono text-[10px] font-bold border ${modeBadge(t.mode)}`}
                            >
                              {t.mode}
                            </span>
                            <span className="font-mono font-medium text-slate-900 dark:text-slate-100 truncate">
                              {publicUrl}
                            </span>
                            <ArrowRight className="w-3 h-3 text-slate-400 shrink-0" />
                            <span className="font-mono text-slate-500 dark:text-slate-400 truncate">
                              {t.target}
                            </span>
                          </div>
                          <div className="flex items-center gap-1.5">
                            <CopyButton value={publicUrl} />
                            {isWeb ? (
                              <button
                                type="button"
                                onClick={() => api.OpenExternal(publicUrl)}
                                className="inline-flex items-center gap-1 px-2 py-1 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-700 transition"
                                title="Open in browser"
                              >
                                <ExternalLink className="w-3.5 h-3.5" />
                              </button>
                            ) : null}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                ) : null}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

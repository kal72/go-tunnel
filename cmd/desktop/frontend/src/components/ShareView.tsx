import { useState, type KeyboardEvent } from 'react';
import { Play, Plus, Square, X } from 'lucide-react';
import { api } from '../lib/bridge';
import type { SessionStatus } from '../types/gotunnel';
import { StatusBadge } from './StatusBadge';

interface ShareViewProps {
  defaultShareName: string;
  defaultCidrs: string[];
  status: SessionStatus;
}

export function ShareView({
  defaultShareName,
  defaultCidrs,
  status,
}: ShareViewProps) {
  const [shareName, setShareName] = useState(defaultShareName || '');
  const [restrict, setRestrict] = useState(defaultCidrs.length > 0);
  const [cidrs, setCidrs] = useState<string[]>(defaultCidrs);
  const [cidrInput, setCidrInput] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const running =
    status.state === 'connected' ||
    status.state === 'connecting' ||
    status.state === 'reconnecting';

  const addCidr = () => {
    const val = cidrInput.trim();
    if (!val || cidrs.includes(val)) return;
    setCidrs([...cidrs, val]);
    setCidrInput('');
  };

  const handleKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      addCidr();
    }
  };

  const handleToggle = async () => {
    setError('');
    setBusy(true);
    try {
      if (running) {
        await api.StopShare();
      } else {
        await api.StartShare(shareName, restrict ? cidrs : []);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-extrabold text-slate-900 dark:text-white tracking-tight">
            Share This Host
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Expose this machine&apos;s local LAN and internet exit over Yamux without any Web UI config.
          </p>
        </div>
        <StatusBadge state={status.state} />
      </div>

      <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 shadow-xs p-5 space-y-5">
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
            className="w-full max-w-sm px-3 py-2 text-sm font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 text-slate-900 dark:text-white disabled:opacity-60 focus:border-blue-500 focus:outline-none"
          />
        </div>

        {/* Access Policy */}
        <div className="space-y-3">
          <div className="text-xs font-semibold text-slate-700 dark:text-slate-300">
            Access Policy
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <button
              type="button"
              disabled={running}
              onClick={() => setRestrict(false)}
              className={`text-left p-3.5 rounded-xl border transition disabled:opacity-60 ${
                !restrict
                  ? 'border-blue-300 bg-blue-50/70 dark:bg-blue-500/15 dark:border-blue-500/40'
                  : 'border-slate-200 bg-slate-50/60 dark:border-slate-700 dark:bg-slate-800/60'
              }`}
            >
              <div className="text-xs font-bold text-slate-900 dark:text-white">
                Full LAN + Internet Exit
              </div>
              <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                Allow connected clients (owner/Admin RBAC) to reach all reachable hosts.
              </p>
            </button>
            <button
              type="button"
              disabled={running}
              onClick={() => setRestrict(true)}
              className={`text-left p-3.5 rounded-xl border transition disabled:opacity-60 ${
                restrict
                  ? 'border-blue-300 bg-blue-50/70 dark:bg-blue-500/15 dark:border-blue-500/40'
                  : 'border-slate-200 bg-slate-50/60 dark:border-slate-700 dark:bg-slate-800/60'
              }`}
            >
              <div className="text-xs font-bold text-slate-900 dark:text-white">
                Restrict by CIDR (<code className="font-mono">--allow</code>)
              </div>
              <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                DNS-rebinding safe whitelist limiting destinations to selected subnets.
              </p>
            </button>
          </div>

          {restrict ? (
            <div className="space-y-2.5 pt-1">
              <div className="flex items-center gap-2 max-w-md">
                <input
                  type="text"
                  value={cidrInput}
                  disabled={running}
                  onChange={(e) => setCidrInput(e.target.value)}
                  onKeyDown={handleKeyDown}
                  placeholder="192.168.1.0/24"
                  className="flex-1 px-3 py-1.5 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 text-slate-900 dark:text-white focus:border-blue-500 focus:outline-none"
                />
                <button
                  type="button"
                  disabled={running}
                  onClick={addCidr}
                  className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg text-xs font-semibold border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-700 dark:text-slate-200 hover:bg-slate-50 disabled:opacity-60"
                >
                  <Plus className="w-3.5 h-3.5" />
                  Add
                </button>
              </div>
              {cidrs.length > 0 ? (
                <div className="flex flex-wrap gap-1.5">
                  {cidrs.map((c) => (
                    <span
                      key={c}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-mono font-medium bg-blue-50 text-blue-700 border border-blue-200 dark:bg-blue-500/15 dark:text-blue-300 dark:border-blue-500/30"
                    >
                      {c}
                      {!running ? (
                        <button
                          type="button"
                          onClick={() => setCidrs(cidrs.filter((x) => x !== c))}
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
                  Add at least one CIDR subnet or switch to Full LAN mode.
                </p>
              )}
            </div>
          ) : null}
        </div>

        {error || (status.state === 'error' && status.detail) ? (
          <div className="p-3 rounded-lg bg-rose-50 dark:bg-rose-500/15 border border-rose-200 dark:border-rose-500/30 text-xs text-rose-700 dark:text-rose-300">
            {error || status.detail}
          </div>
        ) : null}

        {status.state === 'connected' && status.detail ? (
          <div className="p-3 rounded-lg bg-emerald-50 dark:bg-emerald-500/15 border border-emerald-200 dark:border-emerald-500/30 text-xs text-emerald-800 dark:text-emerald-300">
            Active: {status.detail}
          </div>
        ) : null}

        <button
          type="button"
          disabled={
            busy ||
            (!running && (!shareName.trim() || (restrict && cidrs.length === 0)))
          }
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
              Stop Sharing
            </>
          ) : (
            <>
              <Play className="w-3.5 h-3.5 fill-current" />
              Start Sharing
            </>
          )}
        </button>
      </div>
    </div>
  );
}

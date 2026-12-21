import { useState, type FormEvent } from 'react';
import { ArrowRight, Play, Plus, Square, Trash2 } from 'lucide-react';
import { api } from '../lib/bridge';
import type { ForwardPreset, SessionStatus } from '../types/gotunnel';
import { CopyButton } from './CopyButton';
import { StatusBadge } from './StatusBadge';

interface ForwardViewProps {
  presets: ForwardPreset[];
  statuses: Record<string, SessionStatus>;
  onPresetsChange: (presets: ForwardPreset[]) => void;
}

export function ForwardView({
  presets,
  statuses,
  onPresetsChange,
}: ForwardViewProps) {
  const [label, setLabel] = useState('');
  const [hostname, setHostname] = useState('');
  const [remotePort, setRemotePort] = useState('3389');
  const [localPort, setLocalPort] = useState('3389');
  const [error, setError] = useState('');
  const [saving, setSaving] = useState(false);

  const handleAdd = async (e: FormEvent) => {
    e.preventDefault();
    setError('');
    setSaving(true);
    try {
      const rp = Number(remotePort);
      const lp = Number(localPort || remotePort);
      const saved = await api.SaveForwardPreset({
        id: '',
        label,
        hostname,
        remotePort: rp,
        localPort: lp,
      });
      const exists = presets.some((p) => p.id === saved.id);
      const next = exists
        ? presets.map((p) => (p.id === saved.id ? saved : p))
        : [...presets, saved];
      onPresetsChange(next);
      setLabel('');
      setHostname('');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  };

  const handleToggle = async (id: string, running: boolean) => {
    setError('');
    try {
      if (running) {
        await api.StopForward(id);
      } else {
        await api.StartForward(id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleDelete = async (id: string) => {
    setError('');
    try {
      await api.DeleteForwardPreset(id);
      onPresetsChange(presets.filter((p) => p.id !== id));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-xl font-extrabold text-slate-900 dark:text-white tracking-tight">
          TCP Port Forward
        </h2>
        <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
          Expose remote <code className="font-mono">mode=tcp</code> services (RDP, Postgres, MySQL, Redis) on localhost over port 443.
        </p>
      </div>

      {/* Add Preset Form */}
      <form
        onSubmit={handleAdd}
        className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 shadow-xs p-4 space-y-3"
      >
        <div className="text-xs font-bold text-slate-700 dark:text-slate-200">
          Add Forward Preset
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-12 gap-2.5">
          <input
            type="text"
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            placeholder="Label (e.g. Office RDP)"
            className="sm:col-span-3 px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 text-slate-900 dark:text-white focus:bg-white dark:focus:bg-slate-900 focus:border-blue-500 focus:outline-none"
          />
          <input
            type="text"
            required
            value={hostname}
            onChange={(e) => setHostname(e.target.value)}
            placeholder="rdp.example.com"
            className="sm:col-span-4 px-3 py-2 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 text-slate-900 dark:text-white focus:bg-white dark:focus:bg-slate-900 focus:border-blue-500 focus:outline-none"
          />
          <input
            type="number"
            min={1}
            max={65535}
            required
            value={remotePort}
            onChange={(e) => setRemotePort(e.target.value)}
            placeholder="Remote"
            title="Remote port"
            className="sm:col-span-2 px-3 py-2 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 text-slate-900 dark:text-white focus:bg-white dark:focus:bg-slate-900 focus:border-blue-500 focus:outline-none"
          />
          <input
            type="number"
            min={1}
            max={65535}
            value={localPort}
            onChange={(e) => setLocalPort(e.target.value)}
            placeholder="Local"
            title="Local port"
            className="sm:col-span-2 px-3 py-2 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 text-slate-900 dark:text-white focus:bg-white dark:focus:bg-slate-900 focus:border-blue-500 focus:outline-none"
          />
          <button
            type="submit"
            disabled={saving}
            className="sm:col-span-1 inline-flex items-center justify-center rounded-lg bg-blue-600 hover:bg-blue-700 text-white py-2 text-xs font-semibold transition"
            title="Save preset"
          >
            <Plus className="w-4 h-4" />
          </button>
        </div>
      </form>

      {error ? (
        <div className="p-3 rounded-xl bg-rose-50 dark:bg-rose-500/15 border border-rose-200 dark:border-rose-500/30 text-xs text-rose-700 dark:text-rose-300">
          {error}
        </div>
      ) : null}

      {/* Saved Presets */}
      {presets.length === 0 ? (
        <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 p-10 text-center">
          <p className="text-sm font-semibold text-slate-700 dark:text-slate-200">
            No forward presets yet
          </p>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Save frequently used RDP, database, or SSH forwards above.
          </p>
        </div>
      ) : (
        <div className="space-y-2.5">
          {presets.map((p) => {
            const live = statuses[p.id];
            const state = live?.state ?? 'stopped';
            const running =
              state === 'connected' ||
              state === 'connecting' ||
              state === 'reconnecting';
            const localAddr = `127.0.0.1:${p.localPort}`;
            return (
              <div
                key={p.id}
                className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 shadow-xs p-4 flex flex-wrap items-center justify-between gap-3"
              >
                <div className="space-y-1 min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-bold text-slate-900 dark:text-white">
                      {p.label}
                    </span>
                    <StatusBadge state={state} />
                  </div>
                  <div className="flex items-center gap-2 text-xs font-mono text-slate-500 dark:text-slate-400">
                    <span className="text-slate-800 dark:text-slate-200 font-semibold">
                      {localAddr}
                    </span>
                    <ArrowRight className="w-3 h-3" />
                    <span>
                      {p.hostname}:{p.remotePort}
                    </span>
                  </div>
                  {live?.state === 'error' && live.detail ? (
                    <p className="text-[11px] font-mono text-rose-600 dark:text-rose-400">
                      {live.detail}
                    </p>
                  ) : null}
                </div>

                <div className="flex items-center gap-2">
                  <CopyButton value={localAddr} label="Copy" />
                  <button
                    type="button"
                    onClick={() => handleToggle(p.id, running)}
                    className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold transition ${
                      running
                        ? 'bg-rose-50 hover:bg-rose-100 text-rose-700 border border-rose-200 dark:bg-rose-500/15 dark:text-rose-300 dark:border-rose-500/30'
                        : 'bg-blue-600 hover:bg-blue-700 text-white'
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
                  <button
                    type="button"
                    onClick={() => handleDelete(p.id)}
                    className="p-1.5 rounded-lg text-slate-400 hover:text-rose-600 hover:bg-rose-50 dark:hover:bg-rose-500/15 transition"
                    title="Delete preset"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

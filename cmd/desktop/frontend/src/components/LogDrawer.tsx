import { useEffect, useRef, useState } from 'react';
import { ChevronDown, ChevronUp, Download, Trash2 } from 'lucide-react';
import { api, isWailsRuntime } from '../lib/bridge';
import type { LogEntry } from '../types/gotunnel';
import { CopyButton } from './CopyButton';

interface LogDrawerProps {
  logs: LogEntry[];
  fullPage?: boolean;
  onClear: () => void;
}

const levelTone = (level: string) => {
  switch (level) {
    case 'ERROR':
    case 'FATAL':
      return 'text-rose-600 dark:text-rose-400';
    case 'WARN':
      return 'text-amber-600 dark:text-amber-400';
    default:
      return 'text-blue-600 dark:text-blue-400';
  }
};

export function LogDrawer({ logs, fullPage = false, onClear }: LogDrawerProps) {
  const [open, setOpen] = useState(fullPage);
  const [filter, setFilter] = useState('all');
  const endRef = useRef<HTMLDivElement>(null);

  const visible = logs.filter((l) => {
    if (filter === 'all') return true;
    return l.source.toLowerCase().includes(filter);
  });

  useEffect(() => {
    if (open || fullPage) {
      endRef.current?.scrollIntoView({ behavior: 'auto' });
    }
  }, [visible.length, open, fullPage]);

  const rawText = visible
    .map((l) => `[${l.timestamp}] ${l.level} [${l.source}] ${l.message}`)
    .join('\n');

  const controls = (
    <div className="flex items-center gap-2">
      <select
        value={filter}
        onChange={(e) => setFilter(e.target.value)}
        className="text-[11px] font-medium px-2 py-1 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-700 dark:text-slate-200 focus:outline-none"
      >
        <option value="all">All Sources</option>
        <option value="tunnel">Tunnels</option>
        <option value="forward">Forward</option>
        <option value="share">Share</option>
        <option value="connect">Connect</option>
        <option value="auth">Auth</option>
      </select>
      <CopyButton value={rawText} label="Copy" />
      {fullPage ? (
        <button
          type="button"
          onClick={() => {
            if (isWailsRuntime()) void api.ExportDiagnostics();
          }}
          className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-700 transition"
          title="Export sanitized diagnostics JSON"
        >
          <Download className="w-3.5 h-3.5" />
          Export
        </button>
      ) : null}
      <button
        type="button"
        onClick={onClear}
        className="p-1 rounded-md text-slate-400 hover:text-rose-600 hover:bg-rose-50 dark:hover:bg-rose-500/15 transition"
        title="Clear logs"
      >
        <Trash2 className="w-3.5 h-3.5" />
      </button>
    </div>
  );

  const body = (
    <div
      className={`gt-scroll overflow-y-auto font-mono text-[11px] leading-relaxed p-3 bg-white dark:bg-slate-950 ${
        fullPage ? 'flex-1' : 'h-44'
      }`}
    >
      {visible.length === 0 ? (
        <div className="text-slate-400 dark:text-slate-500 py-4 text-center">
          No log entries yet.
        </div>
      ) : (
        visible.map((l) => (
          <div
            key={l.id}
            className="flex gap-2 py-0.5 border-b border-slate-50 dark:border-slate-900"
          >
            <span className="text-slate-400 shrink-0">{l.timestamp}</span>
            <span className={`font-bold w-12 shrink-0 ${levelTone(l.level)}`}>
              {l.level}
            </span>
            <span className="text-slate-500 dark:text-slate-400 shrink-0">
              [{l.source}]
            </span>
            <span className="text-slate-800 dark:text-slate-200 break-all">
              {l.message}
            </span>
          </div>
        ))
      )}
      <div ref={endRef} />
    </div>
  );

  if (fullPage) {
    return (
      <div className="h-full flex flex-col space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-xl font-extrabold text-slate-900 dark:text-white tracking-tight">
              Live Logs
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Real-time event stream across tunnels, forwards, and LAN sessions (last 500 entries).
            </p>
          </div>
          {controls}
        </div>
        <div className="flex-1 min-h-0 flex flex-col rounded-xl border border-slate-200 dark:border-slate-800 overflow-hidden shadow-xs">
          {body}
        </div>
      </div>
    );
  }

  return (
    <div className="border-t border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900 shrink-0">
      <div className="px-4 h-9 flex items-center justify-between gap-3">
        <button
          type="button"
          onClick={() => setOpen(!open)}
          className="flex items-center gap-2 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:text-blue-600 transition"
        >
          {open ? (
            <ChevronDown className="w-3.5 h-3.5" />
          ) : (
            <ChevronUp className="w-3.5 h-3.5" />
          )}
          <span>Live Console</span>
          <span className="px-1.5 py-0.5 rounded-full text-[10px] font-mono bg-slate-200/80 dark:bg-slate-800 text-slate-600 dark:text-slate-300">
            {visible.length}
          </span>
        </button>
        {open ? controls : null}
      </div>
      {open ? body : null}
    </div>
  );
}

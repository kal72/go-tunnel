import type { SessionState } from '../types/gotunnel';

interface StatusBadgeProps {
  state: SessionState;
  label?: string;
}

const stateStyles: Record<
  SessionState,
  { bg: string; text: string; border: string; dot: string; textLabel: string }
> = {
  connected: {
    bg: 'bg-emerald-50 dark:bg-emerald-500/15',
    text: 'text-emerald-700 dark:text-emerald-300',
    border: 'border-emerald-200 dark:border-emerald-500/30',
    dot: 'bg-emerald-500',
    textLabel: 'Connected',
  },
  connecting: {
    bg: 'bg-blue-50 dark:bg-blue-500/15',
    text: 'text-blue-700 dark:text-blue-300',
    border: 'border-blue-200 dark:border-blue-500/30',
    dot: 'bg-blue-500 animate-pulse',
    textLabel: 'Connecting',
  },
  reconnecting: {
    bg: 'bg-amber-50 dark:bg-amber-500/15',
    text: 'text-amber-700 dark:text-amber-300',
    border: 'border-amber-200 dark:border-amber-500/30',
    dot: 'bg-amber-500 animate-pulse',
    textLabel: 'Reconnecting',
  },
  error: {
    bg: 'bg-rose-50 dark:bg-rose-500/15',
    text: 'text-rose-700 dark:text-rose-300',
    border: 'border-rose-200 dark:border-rose-500/30',
    dot: 'bg-rose-500',
    textLabel: 'Error',
  },
  stopped: {
    bg: 'bg-slate-100 dark:bg-slate-800',
    text: 'text-slate-600 dark:text-slate-400',
    border: 'border-slate-200 dark:border-slate-700',
    dot: 'bg-slate-400 dark:bg-slate-500',
    textLabel: 'Stopped',
  },
};

export function StatusBadge({ state, label }: StatusBadgeProps) {
  const style = stateStyles[state] ?? stateStyles.stopped;
  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-semibold border ${style.bg} ${style.text} ${style.border}`}
    >
      <span className={`w-1.5 h-1.5 rounded-full ${style.dot}`} />
      {label ?? style.textLabel}
    </span>
  );
}

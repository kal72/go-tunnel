import {
  ArrowLeftRight,
  Globe,
  ScrollText,
  Settings,
  Share2,
  Shield,
} from 'lucide-react';
import appIcon from '../assets/appicon.png';
import type { NavTab, SessionState } from '../types/gotunnel';

interface SidebarProps {
  activeTab: NavTab;
  onSelect: (tab: NavTab) => void;
  activeTunnels: number;
  activeForwards: number;
  connectState: SessionState;
  shareState: SessionState;
  serverUrl: string;
  isDev: boolean;
}

interface NavItem {
  id: NavTab;
  label: string;
  icon: typeof Globe;
  badge?: string | number;
  badgeTone?: 'blue' | 'emerald';
}

export function Sidebar({
  activeTab,
  onSelect,
  activeTunnels,
  activeForwards,
  connectState,
  shareState,
  serverUrl,
  isDev,
}: SidebarProps) {
  const isOnline = (s: SessionState) =>
    s === 'connected' || s === 'connecting' || s === 'reconnecting';

  const groups: { title: string; items: NavItem[] }[] = [
    {
      title: 'Public',
      items: [
        {
          id: 'tunnels',
          label: 'Tunnels',
          icon: Globe,
          badge: activeTunnels > 0 ? activeTunnels : undefined,
          badgeTone: 'blue',
        },
        {
          id: 'forward',
          label: 'Port Forward',
          icon: ArrowLeftRight,
          badge: activeForwards > 0 ? activeForwards : undefined,
          badgeTone: 'blue',
        },
      ],
    },
    {
      title: 'Private LAN',
      items: [
        {
          id: 'connect',
          label: 'Connect Host',
          icon: Shield,
          badge: isOnline(connectState) ? 'ON' : undefined,
          badgeTone: 'emerald',
        },
        {
          id: 'share',
          label: 'Share Host',
          icon: Share2,
          badge: isOnline(shareState) ? 'ON' : undefined,
          badgeTone: 'emerald',
        },
      ],
    },
    {
      title: 'System',
      items: [
        { id: 'logs', label: 'Live Logs', icon: ScrollText },
        { id: 'settings', label: 'Settings', icon: Settings },
      ],
    },
  ];

  const statusLabel = isDev
    ? serverUrl.replace(/^https?:\/\//, '')
    : 'GoTunnel Service';

  return (
    <aside className="w-56 shrink-0 bg-white dark:bg-slate-900 border-r border-slate-200 dark:border-slate-800 flex flex-col justify-between select-none">
      <div>
        {/* Brand Header */}
        <div className="h-16 px-5 flex items-center gap-2.5 border-b border-slate-100 dark:border-slate-800">
          <img
            src={appIcon}
            alt="GoTunnel"
            className="w-8 h-8 object-contain shrink-0"
          />
          <div className="min-w-0">
            <div className="text-sm font-extrabold text-slate-900 dark:text-white tracking-tight">
              GoTunnel
            </div>
            <div className="text-[10px] font-medium text-slate-400 truncate">
              Desktop Client
            </div>
          </div>
        </div>

        {/* Navigation Groups */}
        <nav className="p-3 space-y-5">
          {groups.map((group) => (
            <div key={group.title}>
              <div className="px-2.5 mb-1.5 text-[10px] font-bold uppercase tracking-widest text-slate-400 dark:text-slate-500">
                {group.title}
              </div>
              <div className="space-y-0.5">
                {group.items.map((item) => {
                  const Icon = item.icon;
                  const active = activeTab === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => onSelect(item.id)}
                      className={`w-full flex items-center justify-between gap-2 px-2.5 py-2 rounded-lg text-[13px] font-medium transition ${
                        active
                          ? 'bg-blue-50 text-blue-700 dark:bg-blue-500/15 dark:text-blue-300 font-semibold'
                          : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-100'
                      }`}
                    >
                      <span className="flex items-center gap-2.5 min-w-0">
                        <Icon
                          className={`w-4 h-4 shrink-0 ${
                            active
                              ? 'text-blue-600 dark:text-blue-400'
                              : 'text-slate-400 dark:text-slate-500'
                          }`}
                        />
                        <span className="truncate">{item.label}</span>
                      </span>
                      {item.badge !== undefined ? (
                        <span
                          className={`px-1.5 py-0.5 rounded-full text-[10px] font-bold leading-none ${
                            item.badgeTone === 'emerald'
                              ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-500/20 dark:text-emerald-300'
                              : 'bg-blue-100 text-blue-700 dark:bg-blue-500/20 dark:text-blue-300'
                          }`}
                        >
                          {item.badge}
                        </span>
                      ) : null}
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>
      </div>

      {/* Footer Status Summary */}
      <div className="p-3.5 border-t border-slate-100 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/60 space-y-1.5">
        <div className="flex items-center gap-2 text-[11px] font-semibold text-slate-700 dark:text-slate-300">
          <span
            className={`w-2 h-2 rounded-full ${
              activeTunnels + activeForwards > 0 || isOnline(connectState) || isOnline(shareState)
                ? 'bg-emerald-500'
                : 'bg-slate-400'
            }`}
          />
          <span className="truncate" title={isDev ? serverUrl : statusLabel}>
            {statusLabel}
          </span>
        </div>
        <div className="flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
          <span>Active tunnels</span>
          <span className="font-mono font-semibold text-slate-700 dark:text-slate-200">
            {activeTunnels}
          </span>
        </div>
        <div className="flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
          <span>LAN proxy</span>
          <span className="font-semibold text-slate-700 dark:text-slate-200">
            {isOnline(connectState) ? 'Connected' : 'Idle'}
          </span>
        </div>
      </div>
    </aside>
  );
}

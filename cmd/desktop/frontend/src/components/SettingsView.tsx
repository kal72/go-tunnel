import { useEffect, useState } from 'react';
import {
  Download,
  ExternalLink,
  LogOut,
  Moon,
  Power,
  RefreshCw,
  ShieldCheck,
  Sun,
} from 'lucide-react';
import { api, isWailsRuntime } from '../lib/bridge';
import type { AppState, AuthStatus, TUNStatus, UpdateInfo } from '../types/gotunnel';

interface SettingsViewProps {
  auth: AuthStatus;
  appState: AppState;
  version: string;
  onThemeChange: (theme: 'light' | 'dark') => void;
  onServerUrlSaved: (url: string) => void;
  onLoggedOut: () => void;
}

export function SettingsView({
  auth,
  appState,
  version,
  onThemeChange,
  onServerUrlSaved,
  onLoggedOut,
}: SettingsViewProps) {
  const [serverUrl, setServerUrl] = useState(appState.serverUrl);
  const [minimizeToTray, setMinimizeToTray] = useState(appState.minimizeToTray);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  const [updateInfo, setUpdateInfo] = useState<UpdateInfo | null>(null);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [updateError, setUpdateError] = useState('');
  const [tunStatus, setTunStatus] = useState<TUNStatus | null>(null);
  const [downloadingWintun, setDownloadingWintun] = useState(false);
  const [diagMessage, setDiagMessage] = useState('');

  useEffect(() => {
    if (!isWailsRuntime()) return;
    api
      .GetTUNStatus()
      .then((res) => setTunStatus(res))
      .catch(() => {});
  }, []);

  const saveServer = async () => {
    setError('');
    setMessage('');
    try {
      await api.UpdateServerURL(serverUrl);
      onServerUrlSaved(serverUrl);
      setMessage('Server URL saved.');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const toggleTray = async () => {
    const next = !minimizeToTray;
    setMinimizeToTray(next);
    await api.SavePreferences(appState.theme, next);
  };

  const handleCheckUpdate = async () => {
    setCheckingUpdate(true);
    setUpdateError('');
    try {
      const info = await api.CheckForUpdate();
      setUpdateInfo(info);
    } catch (err) {
      setUpdateError(err instanceof Error ? err.message : String(err));
    } finally {
      setCheckingUpdate(false);
    }
  };

  const handleDownloadWintun = async () => {
    setDownloadingWintun(true);
    setDiagMessage('');
    setError('');
    try {
      await api.DownloadWintun();
      const updated = await api.GetTUNStatus();
      setTunStatus(updated);
      setDiagMessage('Wintun driver installed successfully.');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setDownloadingWintun(false);
    }
  };

  const handleExportDiagnostics = async () => {
    setDiagMessage('');
    setError('');
    try {
      const saved = await api.ExportDiagnostics();
      if (saved) setDiagMessage(`Diagnostics exported to ${saved}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleLogout = async () => {
    await api.Logout();
    onLoggedOut();
  };

  const isDev = version === 'dev';

  const missingWintun =
    tunStatus !== null &&
    !tunStatus.ready &&
    tunStatus.note.toLowerCase().includes('wintun');

  return (
    <div className="space-y-5 max-w-2xl">
      <div>
        <h2 className="text-xl font-extrabold text-slate-900 dark:text-white tracking-tight">
          Settings
        </h2>
        <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
          {isDev
            ? 'Manage appearance, server endpoint, TUN prerequisites, and diagnostics.'
            : 'Manage appearance, TUN prerequisites, and diagnostics.'}
        </p>
      </div>

      {/* Account & Server */}
      <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 shadow-xs p-5 space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <div className="text-sm font-bold text-slate-900 dark:text-white">
              Account Session
            </div>
            <div className="text-xs text-slate-500 dark:text-slate-400 font-mono mt-0.5">
              Token: {auth.tokenPrefix || 'jwt'}
            </div>
          </div>
          <button
            type="button"
            onClick={handleLogout}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold border border-rose-200 bg-rose-50 hover:bg-rose-100 text-rose-700 dark:bg-rose-500/15 dark:border-rose-500/30 dark:text-rose-300 transition"
          >
            <LogOut className="w-3.5 h-3.5" />
            Logout
          </button>
        </div>

        {isDev ? (
          <div className="pt-3 border-t border-slate-100 dark:border-slate-800 space-y-2">
            <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300">
              Web UI Server URL{' '}
              <span className="text-[10px] font-normal text-amber-600 dark:text-amber-400">
                (dev only)
              </span>
            </label>
            <div className="flex gap-2">
              <input
                type="url"
                value={serverUrl}
                onChange={(e) => setServerUrl(e.target.value)}
                className="flex-1 px-3 py-2 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 text-slate-900 dark:text-white focus:border-blue-500 focus:outline-none"
              />
              <button
                type="button"
                onClick={saveServer}
                className="px-4 py-2 rounded-lg text-xs font-semibold bg-blue-600 hover:bg-blue-700 text-white transition"
              >
                Save
              </button>
            </div>
            {message ? (
              <p className="text-xs text-emerald-600 dark:text-emerald-400">{message}</p>
            ) : null}
          </div>
        ) : null}
        {error ? (
          <p className="text-xs text-rose-600 dark:text-rose-400">{error}</p>
        ) : null}
      </div>

      {/* Appearance & Window Behavior */}
      <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 shadow-xs p-5 space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <div className="text-sm font-bold text-slate-900 dark:text-white">
              Theme
            </div>
            <div className="text-xs text-slate-500 dark:text-slate-400">
              Switch between light (matches landing &amp; docs) and dark mode.
            </div>
          </div>
          <div className="inline-flex p-1 rounded-lg bg-slate-100 dark:bg-slate-800">
            <button
              type="button"
              onClick={() => onThemeChange('light')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-semibold transition ${
                appState.theme === 'light'
                  ? 'bg-white text-blue-600 shadow-xs'
                  : 'text-slate-500 dark:text-slate-400'
              }`}
            >
              <Sun className="w-3.5 h-3.5" />
              Light
            </button>
            <button
              type="button"
              onClick={() => onThemeChange('dark')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-semibold transition ${
                appState.theme === 'dark'
                  ? 'bg-slate-900 text-blue-400 shadow-xs'
                  : 'text-slate-500 dark:text-slate-400'
              }`}
            >
              <Moon className="w-3.5 h-3.5" />
              Dark
            </button>
          </div>
        </div>

        <div className="pt-3 border-t border-slate-100 dark:border-slate-800 flex items-center justify-between">
          <div>
            <div className="text-sm font-bold text-slate-900 dark:text-white">
              Keep Running on Window Close
            </div>
            <div className="text-xs text-slate-500 dark:text-slate-400">
              Hide window instead of stopping active tunnels (use Dock or menu bar to reopen).
            </div>
          </div>
          <button
            type="button"
            onClick={toggleTray}
            className={`w-11 h-6 rounded-full transition relative ${
              minimizeToTray ? 'bg-blue-600' : 'bg-slate-300 dark:bg-slate-700'
            }`}
            aria-pressed={minimizeToTray}
          >
            <span
              className={`absolute top-0.5 w-5 h-5 rounded-full bg-white shadow transition-transform ${
                minimizeToTray ? 'left-5' : 'left-0.5'
              }`}
            />
          </button>
        </div>
      </div>

      {/* TUN Driver & Diagnostics */}
      <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 shadow-xs p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-0.5">
            <div className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
              <ShieldCheck className="w-4 h-4 text-blue-600" />
              <span>TUN VPN Environment</span>
            </div>
            <div className="text-xs text-slate-500 dark:text-slate-400">
              {tunStatus ? tunStatus.note : 'Checking platform readiness...'}
            </div>
          </div>
          {missingWintun ? (
            <button
              type="button"
              disabled={downloadingWintun}
              onClick={handleDownloadWintun}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-blue-600 hover:bg-blue-700 text-white disabled:opacity-60 transition"
            >
              <Download className="w-3.5 h-3.5" />
              {downloadingWintun ? 'Downloading...' : 'Install wintun.dll'}
            </button>
          ) : null}
        </div>

        <div className="pt-3 border-t border-slate-100 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="text-sm font-bold text-slate-900 dark:text-white">
              Diagnostic Bundle
            </div>
            <div className="text-xs text-slate-500 dark:text-slate-400">
              Export sanitized session states and recent logs (no tokens or passwords).
            </div>
          </div>
          <button
            type="button"
            onClick={handleExportDiagnostics}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-700 transition"
          >
            <Download className="w-3.5 h-3.5" />
            Export JSON
          </button>
        </div>
        {diagMessage ? (
          <p className="text-xs text-emerald-600 dark:text-emerald-400 font-mono break-all">
            {diagMessage}
          </p>
        ) : null}
      </div>

      {/* Updates & Quit */}
      <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 shadow-xs p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="text-sm font-bold text-slate-900 dark:text-white">
              GoTunnel Desktop
            </div>
            <div className="text-xs text-slate-500 dark:text-slate-400 font-mono">
              Current version: {version}
            </div>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={checkingUpdate}
              onClick={handleCheckUpdate}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-700 disabled:opacity-60 transition"
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${checkingUpdate ? 'animate-spin' : ''}`}
              />
              Check Updates
            </button>
            <button
              type="button"
              onClick={() => api.QuitApp()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold border border-rose-200 bg-rose-50 hover:bg-rose-100 text-rose-700 dark:bg-rose-500/15 dark:border-rose-500/30 dark:text-rose-300 transition"
            >
              <Power className="w-3.5 h-3.5" />
              Quit &amp; Stop All
            </button>
          </div>
        </div>

        {updateError ? (
          <p className="text-xs text-rose-600 dark:text-rose-400">{updateError}</p>
        ) : null}

        {updateInfo ? (
          <div
            className={`p-3 rounded-lg border text-xs flex flex-wrap items-center justify-between gap-2 ${
              updateInfo.updateAvailable
                ? 'bg-blue-50 border-blue-200 text-blue-800 dark:bg-blue-500/15 dark:border-blue-500/30 dark:text-blue-200'
                : 'bg-emerald-50 border-emerald-200 text-emerald-800 dark:bg-emerald-500/15 dark:border-emerald-500/30 dark:text-emerald-200'
            }`}
          >
            <span>
              {updateInfo.updateAvailable
                ? `New version available: ${updateInfo.latestVersion} (current: ${updateInfo.currentVersion})`
                : `Server version is ${updateInfo.latestVersion || 'up to date'}.`}
            </span>
            {updateInfo.updateAvailable && updateInfo.downloadUrl ? (
              <button
                type="button"
                onClick={() => api.OpenExternal(updateInfo.downloadUrl)}
                className="inline-flex items-center gap-1 font-semibold underline"
              >
                Download
                <ExternalLink className="w-3 h-3" />
              </button>
            ) : null}
          </div>
        ) : null}
      </div>
    </div>
  );
}

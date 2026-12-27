import {
  Cloud,
  Eye,
  EyeOff,
  FileUp,
  Fingerprint,
  Lock,
  Shield,
} from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { BRAND } from '../../src/config/brand';
import { bytesToHex } from '../../src/core/crypto/bytes';
import { authenticateWithStoredPrfSlots } from '../../src/core/crypto/webauthnPrf';
import { translateError } from '../../src/core/i18n';
import type {
  VaultSnapshotResponse,
  VaultStatusResponse,
} from '../../src/core/messaging/protocol';
import type { ZeroLatchSettings } from '../../src/core/types';
import { sendExtensionMessage } from '../../src/ui/client';
import { GitHubPill } from '../../src/ui/components/GitHubPill';
import { ToastProvider } from '../../src/ui/components/Toast';
import { ZeroLatchLogo } from '../../src/ui/components/ZeroLatchLogo';
import { useI18n } from '../../src/ui/useI18n';
import { useTheme } from '../../src/ui/useTheme';
import { ImportExportTab } from './tabs/ImportExportTab';
import { SecurityTab } from './tabs/SecurityTab';
import { SpacesSyncTab } from './tabs/SpacesSyncTab';
import { TransparencyTab } from './tabs/TransparencyTab';

type OptionsView = 'spaces' | 'import' | 'security' | 'audit';

function parseOptionsLocation(): {
  view: OptionsView;
  openApprovedSites: boolean;
  approveOrigin: string | null;
  preferPasskeyUnlock: boolean;
} {
  if (typeof window === 'undefined') {
    return {
      view: 'spaces',
      openApprovedSites: false,
      approveOrigin: null,
      preferPasskeyUnlock: false,
    };
  }
  const rawHash = window.location.hash.replace(/^#/, '');
  const [hashName, hashQuery] = rawHash.split('?');
  const searchParams = new URLSearchParams(window.location.search);
  const hashParams = new URLSearchParams(hashQuery ?? '');
  const approveOrigin =
    searchParams.get('approveOrigin') ?? hashParams.get('approveOrigin') ?? null;
  const preferPasskeyUnlock =
    (searchParams.get('unlock') ?? hashParams.get('unlock')) === 'passkey';

  const normalizedHash = (hashName ?? '').toLowerCase();
  if (normalizedHash === 'import') {
    return { view: 'import', openApprovedSites: false, approveOrigin, preferPasskeyUnlock };
  }
  if (normalizedHash === 'audit') {
    return { view: 'audit', openApprovedSites: false, approveOrigin, preferPasskeyUnlock };
  }
  if (normalizedHash === 'sites') {
    return { view: 'security', openApprovedSites: true, approveOrigin, preferPasskeyUnlock };
  }
  if (normalizedHash === 'security' || approveOrigin) {
    return {
      view: 'security',
      openApprovedSites: Boolean(approveOrigin),
      approveOrigin,
      preferPasskeyUnlock,
    };
  }
  return { view: 'spaces', openApprovedSites: false, approveOrigin, preferPasskeyUnlock };
}

function OptionsShell() {
  const initialRoute = parseOptionsLocation();
  const [status, setStatus] = useState<VaultStatusResponse | null>(null);
  const [snapshot, setSnapshot] = useState<VaultSnapshotResponse | null>(null);
  const [settings, setSettings] = useState<ZeroLatchSettings | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [activeView, setActiveView] = useState<OptionsView>(initialRoute.view);
  const [openApprovedSites, setOpenApprovedSites] = useState(initialRoute.openApprovedSites);
  const [pendingApproveOrigin, setPendingApproveOrigin] = useState<string | null>(
    initialRoute.approveOrigin,
  );
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [authErrorTick, setAuthErrorTick] = useState(0);
  const [busy, setBusy] = useState(false);
  const refreshInFlightRef = useRef(false);
  const refreshQueuedRef = useRef(false);

  useTheme(snapshot?.settings.theme ?? settings?.theme ?? 'system');
  const { t } = useI18n(
    snapshot?.settings.language ?? settings?.language ?? 'auto',
    (dict) => dict.options.pageTitle,
  );
  const tRef = useRef(t);
  tRef.current = t;

  const navItems: Array<{ id: OptionsView; label: string; Icon: typeof Cloud }> = [
    { id: 'spaces', label: t.options.navSpaces, Icon: Cloud },
    { id: 'import', label: t.options.navImport, Icon: FileUp },
    { id: 'security', label: t.options.navSecurity, Icon: Shield },
    { id: 'audit', label: t.options.navAudit, Icon: Eye },
  ];

  const refresh = useCallback(async () => {
    if (refreshInFlightRef.current) {
      refreshQueuedRef.current = true;
      return;
    }
    refreshInFlightRef.current = true;
    try {
      do {
        refreshQueuedRef.current = false;
        setLoadError(null);
        const [st, cfg] = await Promise.all([
          sendExtensionMessage<VaultStatusResponse>({ type: 'GET_VAULT_STATUS' }),
          sendExtensionMessage<ZeroLatchSettings>({ type: 'GET_SETTINGS' }),
        ]);
        const snap =
          st.initialized && !st.locked
            ? await sendExtensionMessage<VaultSnapshotResponse>({ type: 'GET_VAULT_SNAPSHOT' })
            : null;
        setStatus(st);
        setSettings(cfg);
        setSnapshot(snap);
      } while (refreshQueuedRef.current);
    } catch (err) {
      const dict = tRef.current;
      setLoadError(err instanceof Error ? translateError(dict, err) : dict.common.connectionFailed);
    } finally {
      refreshInFlightRef.current = false;
    }
  }, []);

  const handleLock = useCallback(async () => {
    try {
      await sendExtensionMessage({ type: 'LOCK_VAULT' });
      await refresh();
    } catch (err) {
      const dict = tRef.current;
      setLoadError(err instanceof Error ? translateError(dict, err) : dict.common.connectionFailed);
    }
  }, [refresh]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    if (typeof chrome === 'undefined' || !chrome.storage?.onChanged) return;
    const watchedKeys = new Set<string>([
      BRAND.sessionDekKey,
      BRAND.vaultKey,
      BRAND.settingsKey,
      BRAND.syncMetaKey,
    ]);
    const onStorageChanged = (
      changes: Record<string, chrome.storage.StorageChange>,
      areaName: string,
    ) => {
      if (areaName !== 'session' && areaName !== 'local') return;
      if (Object.keys(changes).some((k) => watchedKeys.has(k))) {
        void refresh();
      }
    };
    chrome.storage.onChanged.addListener(onStorageChanged);
    return () => chrome.storage.onChanged.removeListener(onStorageChanged);
  }, [refresh]);

  useEffect(() => {
    const onHashChange = () => {
      const next = parseOptionsLocation();
      setActiveView(next.view);
      if (next.openApprovedSites) setOpenApprovedSites(true);
      if (next.approveOrigin) setPendingApproveOrigin(next.approveOrigin);
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  const selectView = (view: OptionsView) => {
    setActiveView(view);
    if (typeof window !== 'undefined') {
      const nextUrl = `${window.location.pathname}${window.location.search}#${view}`;
      window.history.replaceState(null, '', nextUrl);
    }
  };

  const handleApproveOriginConsumed = () => {
    setPendingApproveOrigin(null);
    if (typeof window !== 'undefined' && window.location.search.includes('approveOrigin')) {
      const params = new URLSearchParams(window.location.search);
      params.delete('approveOrigin');
      const qs = params.toString();
      const nextUrl = `${window.location.pathname}${qs ? `?${qs}` : ''}${window.location.hash}`;
      window.history.replaceState(null, '', nextUrl);
    }
  };

  const unlockPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    setBusy(true);
    try {
      const res = await sendExtensionMessage<{ ok: boolean; resumedPendingTab?: boolean }>({
        type: 'UNLOCK_VAULT_PASSWORD',
        password,
      });
      setPassword('');
      if (res?.resumedPendingTab) {
        window.close();
        return;
      }
      await refresh();
    } catch {
      setAuthError(t.auth.wrongPassword);
      setAuthErrorTick((n) => n + 1);
    } finally {
      setBusy(false);
    }
  };

  const unlockPrf = async () => {
    if (!status) return;
    setAuthError(null);
    setBusy(true);
    try {
      const auth = await authenticateWithStoredPrfSlots(status.slots);
      const res = await sendExtensionMessage<{ ok: boolean; resumedPendingTab?: boolean }>({
        type: 'UNLOCK_VAULT_PRF',
        credentialIdBase64Url: auth.credentialIdBase64Url,
        prfOutputHex: bytesToHex(auth.prfOutput),
      });
      if (res?.resumedPendingTab || initialRoute.preferPasskeyUnlock) {
        window.close();
        return;
      }
      await refresh();
    } catch (err) {
      setAuthError(translateError(t, err));
      setAuthErrorTick((n) => n + 1);
    } finally {
      setBusy(false);
    }
  };

  if (loadError) {
    return (
      <div className="flex min-h-full flex-1 flex-col items-center justify-center gap-3 bg-[var(--zl-bg)] px-6 text-center text-[var(--zl-text)]">
        <ZeroLatchLogo size={42} />
        <p className="text-xs text-[var(--zl-danger)]">{loadError}</p>
        <button
          type="button"
          onClick={() => void refresh()}
          className="rounded-[8px] bg-[var(--zl-accent)] px-3.5 py-2 text-xs font-semibold text-white transition active:scale-[0.985]"
        >
          {t.common.retry}
        </button>
      </div>
    );
  }

  if (!status) {
    return (
      <div
        aria-label={t.common.loading}
        className="flex min-h-full flex-1 items-center justify-center bg-[var(--zl-bg)]"
      >
        <ZeroLatchLogo size={36} className="animate-pulse" />
      </div>
    );
  }

  if (!status.initialized) {
    return (
      <div className="zl-fade-up flex min-h-full flex-1 flex-col items-center justify-center bg-[var(--zl-bg)] px-6 py-16 text-center text-[var(--zl-text)]">
        <ZeroLatchLogo size={48} />
        <h1 className="mt-3 text-base font-semibold">{t.options.notInitializedTitle}</h1>
        <p className="mt-1 text-xs text-[var(--zl-text-muted)]">{t.options.notInitializedDesc}</p>
        <div className="mt-5">
          <GitHubPill />
        </div>
      </div>
    );
  }

  if (status.locked || !snapshot) {
    return (
      <div className="zl-fade-up flex min-h-full flex-1 flex-col items-center justify-center bg-[var(--zl-bg)] px-6 py-16 text-[var(--zl-text)]">
        <ZeroLatchLogo size={48} />
        <h1 className="mt-3 text-base font-semibold">{t.auth.lockedTitle}</h1>
        <p className="mt-0.5 text-xs text-[var(--zl-text-muted)]">{t.auth.lockedSubtitle}</p>

        <div className="mt-5 w-full max-w-sm rounded-[12px] border border-[var(--zl-border)] bg-[var(--zl-surface)] p-5 shadow-sm">
          <form onSubmit={(e) => void unlockPassword(e)} className="flex flex-col gap-3">
            <label className="flex flex-col gap-1">
              <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
                {t.auth.masterPassword}
              </span>
              <div className="relative">
                <input
                  type={showPassword ? 'text' : 'password'}
                  autoFocus={!initialRoute.preferPasskeyUnlock || !status.hasPrfSlot}
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="w-full rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] py-2 pr-9 pl-3 text-sm focus:border-[var(--zl-accent)] focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  aria-label={showPassword ? t.qrModal.hide : t.qrModal.show}
                  className="absolute top-1/2 right-2.5 -translate-y-1/2 text-[var(--zl-text-muted)] hover:text-[var(--zl-text)]"
                >
                  {showPassword ? (
                    <EyeOff className="h-3.5 w-3.5" strokeWidth={1.5} />
                  ) : (
                    <Eye className="h-3.5 w-3.5" strokeWidth={1.5} />
                  )}
                </button>
              </div>
            </label>
            {authError && (
              <p
                key={authErrorTick}
                style={{
                  backgroundColor: 'var(--zl-danger-bg)',
                  borderColor: 'var(--zl-danger-border)',
                  color: 'var(--zl-danger)',
                }}
                className="zl-shake rounded-[8px] border px-3 py-2 text-xs"
              >
                {authError}
              </p>
            )}
            <button
              type="submit"
              disabled={busy}
              className="rounded-[8px] bg-[var(--zl-accent)] px-4 py-2 text-sm font-semibold text-white transition hover:bg-[var(--zl-accent-hover)] active:scale-[0.985] disabled:opacity-60"
            >
              {busy ? t.common.unlocking : t.common.unlock}
            </button>
          </form>

          {status.hasPrfSlot && (
            <button
              type="button"
              autoFocus={initialRoute.preferPasskeyUnlock}
              disabled={busy}
              onClick={() => void unlockPrf()}
              className={`mt-3 flex w-full items-center justify-center gap-2 rounded-[8px] border bg-[var(--zl-bg)] px-4 py-2 text-xs font-medium transition hover:bg-[var(--zl-surface-hover)] active:scale-[0.985] ${
                initialRoute.preferPasskeyUnlock
                  ? 'border-[var(--zl-accent)] ring-2 ring-[var(--zl-accent-glow)]'
                  : 'border-[var(--zl-border)]'
              }`}
            >
              <Fingerprint className="h-4 w-4 text-[var(--zl-accent)]" strokeWidth={1.5} />
              {t.auth.passkeyBtn}
            </button>
          )}
        </div>

        <div className="mt-5 flex items-center gap-3">
          <span className="zl-tabular text-[11px] text-[var(--zl-text-muted)]">
            v{BRAND.version}
          </span>
          <GitHubPill />
        </div>
      </div>
    );
  }

  return (
    <ToastProvider closeLabel={t.common.close}>
      <div className="flex min-h-full flex-1 flex-col bg-[var(--zl-bg)] text-[var(--zl-text)] md:flex-row">
        {/* Responsive Navigation: Horizontal bar on <768px, 200px Left Sidebar on md+ */}
        <aside className="flex shrink-0 flex-col justify-between border-b border-[var(--zl-border)] bg-[var(--zl-surface)] p-3 md:w-[200px] md:border-r md:border-b-0">
          <div>
            <div className="flex items-center justify-between px-2 py-1.5">
              <div className="flex items-center gap-2">
                <ZeroLatchLogo size={28} />
                <span className="text-sm font-semibold tracking-tight">{BRAND.name}</span>
              </div>

              <button
                type="button"
                onClick={() => void handleLock()}
                className="rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] p-1.5 text-[var(--zl-text-muted)] hover:bg-[var(--zl-surface-hover)] hover:text-[var(--zl-text)] md:hidden"
                title={t.common.lock}
                aria-label={t.common.lock}
              >
                <Lock className="h-3.5 w-3.5" strokeWidth={1.5} />
              </button>
            </div>

            <nav className="mt-3 flex flex-row flex-wrap gap-1 md:mt-4 md:flex-col md:flex-nowrap">
              {navItems.map(({ id, label, Icon }) => {
                const active = activeView === id;
                return (
                  <button
                    key={id}
                    type="button"
                    onClick={() => selectView(id)}
                    className={`flex shrink-0 items-center gap-2 rounded-[8px] px-2.5 py-2 text-left text-xs font-medium transition active:scale-[0.985] ${
                      active
                        ? 'bg-[var(--zl-accent)] text-white'
                        : 'text-[var(--zl-text-muted)] hover:bg-[var(--zl-surface-hover)] hover:text-[var(--zl-text)]'
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" strokeWidth={1.5} />
                    <span className="truncate">{label}</span>
                  </button>
                );
              })}
            </nav>
          </div>

          <div className="hidden flex-col gap-2.5 md:flex">
            <div className="flex items-center justify-between px-1">
              <span className="zl-tabular text-[11px] text-[var(--zl-text-muted)]">
                v{BRAND.version}
              </span>
              <GitHubPill />
            </div>
            <button
              type="button"
              onClick={() => void handleLock()}
              className="flex items-center gap-2 rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-2.5 py-2 text-xs font-medium text-[var(--zl-text-muted)] transition hover:bg-[var(--zl-surface-hover)] hover:text-[var(--zl-text)] active:scale-[0.985]"
            >
              <Lock className="h-3.5 w-3.5" strokeWidth={1.5} />
              {t.common.lock}
            </button>
          </div>
        </aside>

        {/* Main Canvas */}
        <main className="min-w-0 flex-1 p-4 sm:p-6">
          <div key={activeView} className="zl-fade-up mx-auto max-w-3xl">
            {activeView === 'spaces' && <SpacesSyncTab snapshot={snapshot} onRefresh={refresh} />}
            {activeView === 'import' && <ImportExportTab snapshot={snapshot} onRefresh={refresh} />}
            {activeView === 'security' && (
              <SecurityTab
                snapshot={snapshot}
                onRefresh={refresh}
                initialApprovedSitesOpen={openApprovedSites}
                pendingApproveOrigin={pendingApproveOrigin}
                onApproveOriginConsumed={handleApproveOriginConsumed}
              />
            )}
            {activeView === 'audit' && <TransparencyTab snapshot={snapshot} />}
          </div>
        </main>
      </div>
    </ToastProvider>
  );
}

export default function App() {
  return <OptionsShell />;
}

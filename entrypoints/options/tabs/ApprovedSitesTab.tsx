import { Globe, Plus, ShieldCheck, Trash2 } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import {
  extractOrigin,
  isLocalDevelopmentHost,
  normalizeDomainEntry,
  suggestDomainsForIssuer,
} from '../../../src/core/autofill/domainMatcher';
import { translateError } from '../../../src/core/i18n';
import type { VaultSnapshotResponse } from '../../../src/core/messaging/protocol';
import { sendExtensionMessage } from '../../../src/ui/client';
import { useToast } from '../../../src/ui/components/Toast';
import { useI18n } from '../../../src/ui/useI18n';

function parseStrictHttpsOrigin(raw: string): string | null {
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol !== 'https:') return null;
    return extractOrigin(parsed.origin);
  } catch {
    return null;
  }
}

export function ApprovedSitesTab({
  snapshot,
  onRefresh,
  pendingOrigin,
  onPendingConsumed,
}: {
  snapshot: VaultSnapshotResponse;
  onRefresh: () => Promise<void>;
  pendingOrigin?: string | null;
  onPendingConsumed?: () => void;
}) {
  const { pushToast } = useToast();
  const { t } = useI18n(snapshot.settings.language);
  const [originInput, setOriginInput] = useState(pendingOrigin ?? '');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (pendingOrigin) {
      setOriginInput(pendingOrigin);
    }
  }, [pendingOrigin]);

  const highlightedOrigin = pendingOrigin ? parseStrictHttpsOrigin(pendingOrigin) : null;
  const allSitesEnabled = Boolean(snapshot.settings.autoDetectAllSites);

  const unapprovedVaultOrigins = useMemo(() => {
    const existing = new Set(snapshot.settings.approvedOrigins);
    const out = new Set<string>();
    for (const entry of snapshot.payload.entries) {
      if (entry.deletedAt) continue;
      const candidates = [
        ...entry.allowedDomains,
        ...suggestDomainsForIssuer(entry.issuer),
      ];
      for (const raw of candidates) {
        const domain = normalizeDomainEntry(raw);
        if (!domain || isLocalDevelopmentHost(domain)) continue;
        const origin = `https://${domain}`;
        if (!existing.has(origin)) out.add(origin);
      }
    }
    return Array.from(out).sort();
  }, [snapshot.payload.entries, snapshot.settings.approvedOrigins]);

  const handleToggleAllSites = async () => {
    if (busy) return;
    const nextEnabled = !allSitesEnabled;
    setBusy(true);
    try {
      if (nextEnabled) {
        const granted = await chrome.permissions.request({ origins: ['https://*/*'] });
        if (!granted) {
          pushToast('warning', t.options.autoDetectAllTitle);
          return;
        }
      }
      await sendExtensionMessage({
        type: 'SET_AUTO_DETECT_ALL_SITES',
        enabled: nextEnabled,
      });
      pushToast(
        nextEnabled ? 'success' : 'warning',
        t.options.autoDetectAllTitle,
      );
      await onRefresh();
    } catch (err) {
      pushToast('error', translateError(t, err));
    } finally {
      setBusy(false);
    }
  };

  const handleApproveAllVaultSites = async () => {
    if (busy || unapprovedVaultOrigins.length === 0) return;
    setBusy(true);
    try {
      const granted = await chrome.permissions.request({
        origins: unapprovedVaultOrigins.map((origin) => `${origin}/*`),
      });
      if (!granted) return;
      const res = await sendExtensionMessage<{ addedCount: number }>({
        type: 'REGISTER_ORIGIN_SCRIPTS_BULK',
        origins: unapprovedVaultOrigins,
      });
      pushToast(
        'success',
        t.options.approvedBulkToast.replace('{count}', String(res.addedCount)),
      );
      await onRefresh();
    } catch (err) {
      pushToast('error', translateError(t, err));
    } finally {
      setBusy(false);
    }
  };

  const handleAddOrigin = async (e: React.FormEvent) => {
    e.preventDefault();
    if (busy) return;

    const origin = parseStrictHttpsOrigin(originInput);
    if (!origin) {
      pushToast('error', t.errors.httpsRequired);
      return;
    }

    setBusy(true);
    try {
      const granted = await chrome.permissions.request({ origins: [`${origin}/*`] });
      if (!granted) {
        pushToast('warning', origin);
        return;
      }

      await sendExtensionMessage({ type: 'REGISTER_ORIGIN_SCRIPT', origin });
      setOriginInput('');
      onPendingConsumed?.();
      pushToast('success', origin);
      await onRefresh();
    } catch (err) {
      pushToast('error', translateError(t, err));
    } finally {
      setBusy(false);
    }
  };

  const handleRevokeOrigin = async (origin: string) => {
    if (busy) return;
    setBusy(true);
    try {
      await sendExtensionMessage({
        type: 'UNREGISTER_ORIGIN_SCRIPT',
        origin,
      });
      pushToast('warning', origin);
      await onRefresh();
    } catch (err) {
      pushToast('error', translateError(t, err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex flex-col gap-3">
      {/* Global opt-in all-HTTPS auto-detect toggle */}
      <div
        style={
          allSitesEnabled
            ? {
                backgroundColor: 'var(--zl-success-bg)',
                borderColor: 'var(--zl-success-border)',
              }
            : undefined
        }
        className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-3.5 py-2.5"
      >
        <div className="flex min-w-0 flex-1 items-start gap-2.5">
          <Globe
            className="mt-0.5 h-4 w-4 shrink-0"
            style={{ color: allSitesEnabled ? 'var(--zl-success)' : 'var(--zl-accent)' }}
            strokeWidth={1.5}
          />
          <div className="min-w-0">
            <p className="text-xs font-semibold text-[var(--zl-text)]">
              {t.options.autoDetectAllTitle}
            </p>
            <p className="mt-0.5 text-[11px] text-[var(--zl-text-muted)]">
              {t.options.autoDetectAllSubtitle}
            </p>
          </div>
        </div>
        <button
          type="button"
          disabled={busy}
          onClick={() => void handleToggleAllSites()}
          className={`shrink-0 rounded-[8px] px-3 py-1.5 text-xs font-semibold transition active:scale-[0.985] disabled:opacity-60 ${
            allSitesEnabled
              ? 'border border-[var(--zl-border)] bg-[var(--zl-surface)] text-[var(--zl-text)] hover:bg-[var(--zl-surface-hover)]'
              : 'bg-[var(--zl-accent)] text-white hover:bg-[var(--zl-accent-hover)]'
          }`}
        >
          {allSitesEnabled ? t.options.autoDetectAllDisable : t.options.autoDetectAllEnable}
        </button>
      </div>

      {/* 1-click bulk approval for vault domains */}
      {!allSitesEnabled && unapprovedVaultOrigins.length > 0 && (
        <button
          type="button"
          disabled={busy}
          onClick={() => void handleApproveAllVaultSites()}
          className="inline-flex w-fit items-center gap-1.5 rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-3 py-1.5 text-xs font-medium text-[var(--zl-accent)] transition hover:bg-[var(--zl-surface-hover)] active:scale-[0.985] disabled:opacity-60"
        >
          <ShieldCheck className="h-3.5 w-3.5" strokeWidth={1.5} />
          {t.options.approveAllVaultSites.replace(
            '{count}',
            String(unapprovedVaultOrigins.length),
          )}
        </button>
      )}

      {highlightedOrigin && (
        <div
          style={{
            backgroundColor: 'var(--zl-accent-glow)',
            borderColor: 'var(--zl-accent)',
          }}
          className="rounded-[8px] border px-3 py-2 text-xs font-medium text-[var(--zl-text)]"
        >
          {t.options.approvedSitePrompt.replace('{origin}', highlightedOrigin)}
        </div>
      )}

      <form onSubmit={(e) => void handleAddOrigin(e)} className="flex flex-wrap gap-2">
        <input
          type="url"
          value={originInput}
          onChange={(e) => setOriginInput(e.target.value)}
          placeholder="https://github.com"
          aria-label={t.options.approvedSitesTitle}
          className={`min-w-[180px] flex-1 rounded-[8px] border bg-[var(--zl-bg)] px-3 py-2 text-xs focus:border-[var(--zl-accent)] focus:outline-none ${
            highlightedOrigin
              ? 'border-[var(--zl-accent)] ring-2 ring-[var(--zl-accent-glow)]'
              : 'border-[var(--zl-border)]'
          }`}
        />
        <button
          type="submit"
          disabled={busy}
          className="inline-flex items-center gap-1 rounded-[8px] bg-[var(--zl-accent)] px-3 py-2 text-xs font-semibold text-white hover:bg-[var(--zl-accent-hover)] disabled:opacity-60"
        >
          <Plus className="h-3.5 w-3.5" strokeWidth={1.5} />
          {t.common.add}
        </button>
      </form>

      {snapshot.settings.approvedOrigins.length === 0 ? (
        <p className="text-xs text-[var(--zl-text-muted)]">{t.options.approvedSitesEmpty}</p>
      ) : (
        <div className="flex flex-col gap-1.5">
          {snapshot.settings.approvedOrigins.map((origin) => (
            <div
              key={origin}
              className="flex items-center justify-between gap-2 rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-3 py-2"
            >
              <span className="zl-tabular min-w-0 truncate text-xs font-medium">{origin}</span>
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleRevokeOrigin(origin)}
                className="inline-flex shrink-0 items-center gap-1 rounded-[6px] px-2 py-1 text-xs text-[var(--zl-danger)] hover:bg-[var(--zl-danger-bg)] disabled:opacity-50"
              >
                <Trash2 className="h-3.5 w-3.5" strokeWidth={1.5} />
                {t.options.revokeSite}
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

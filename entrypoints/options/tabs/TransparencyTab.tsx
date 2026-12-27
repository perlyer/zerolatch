import { AlertTriangle, CheckCircle2, Lock, Network, ShieldCheck } from 'lucide-react';
import { useEffect, useState } from 'react';
import { translateError } from '../../../src/core/i18n';
import type { VaultSnapshotResponse } from '../../../src/core/messaging/protocol';
import { sendExtensionMessage } from '../../../src/ui/client';
import { CollapsibleDrawer } from '../../../src/ui/components/CollapsibleDrawer';
import { InfoTooltip } from '../../../src/ui/components/InfoTooltip';
import { useToast } from '../../../src/ui/components/Toast';
import { useI18n } from '../../../src/ui/useI18n';

export function TransparencyTab({ snapshot }: { snapshot: VaultSnapshotResponse }) {
  const { pushToast } = useToast();
  const { t } = useI18n(snapshot.settings.language);
  const [permissions, setPermissions] = useState<chrome.permissions.Permissions | null>(null);
  const [busy, setBusy] = useState(false);
  const [integrityResult, setIntegrityResult] = useState<{
    valid: boolean;
    entryCount: number;
    spaceCount: number;
    slotCount: number;
    payloadBytes: number;
    error?: string;
  } | null>(null);

  useEffect(() => {
    let cancelled = false;
    void chrome.permissions
      .getAll()
      .then((perms) => {
        if (!cancelled) setPermissions(perms);
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [snapshot.settings.approvedOrigins]);

  const runIntegrityCheck = async () => {
    if (busy) return;
    setBusy(true);
    try {
      const res = await sendExtensionMessage<{
        valid: boolean;
        entryCount: number;
        spaceCount: number;
        slotCount: number;
        payloadBytes: number;
        error?: string;
      }>({ type: 'VERIFY_VAULT_INTEGRITY' });
      setIntegrityResult(res);
      pushToast(
        res.valid ? 'success' : 'error',
        res.valid ? t.options.integrityOk : res.error || t.common.error,
      );
    } catch (err) {
      pushToast('error', translateError(t, err));
    } finally {
      setBusy(false);
    }
  };

  const activeCount = snapshot.payload.entries.filter((e) => !e.deletedAt).length;
  const persistedUnlock = Boolean(snapshot.settings.keepUnlockedAcrossRestarts);

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-1.5">
            <h2 className="text-base font-semibold">{t.options.auditTitle}</h2>
            <InfoTooltip text={t.options.auditTooltip} />
          </div>
          <p className="mt-0.5 text-xs text-[var(--zl-text-muted)]">{t.options.auditSubtitle}</p>
        </div>

        <button
          type="button"
          disabled={busy}
          onClick={() => void runIntegrityCheck()}
          className="inline-flex items-center gap-1.5 rounded-[8px] bg-[var(--zl-accent)] px-3.5 py-2 text-xs font-semibold text-white hover:bg-[var(--zl-accent-hover)] disabled:opacity-60"
        >
          <CheckCircle2 className="h-3.5 w-3.5" strokeWidth={1.5} />
          {t.options.verifyIntegrity}
        </button>
      </div>

      <div className="grid gap-3 sm:grid-cols-3">
        <div className="rounded-[12px] border border-[var(--zl-border)] bg-[var(--zl-surface)] p-4">
          <div className="flex items-center justify-between">
            {persistedUnlock ? (
              <AlertTriangle
                className="h-4 w-4"
                style={{ color: 'var(--zl-warning)' }}
                strokeWidth={1.5}
              />
            ) : (
              <Lock className="h-4 w-4 text-[var(--zl-success)]" strokeWidth={1.5} />
            )}
            <span
              style={
                persistedUnlock
                  ? {
                      backgroundColor: 'var(--zl-warning-bg)',
                      borderColor: 'var(--zl-warning-border)',
                      color: 'var(--zl-warning)',
                    }
                  : {
                      backgroundColor: 'var(--zl-success-bg)',
                      borderColor: 'var(--zl-success-border)',
                      color: 'var(--zl-success)',
                    }
              }
              className="rounded-[6px] border px-2 py-0.5 text-[10px] font-medium"
            >
              {persistedUnlock ? t.options.persistedUnlockBadge : t.options.ramOnlyBadge}
            </span>
          </div>
          <div className="mt-2.5 text-xs font-semibold">
            {persistedUnlock ? t.options.persistedUnlockTitle : t.options.ramKeyTitle}
          </div>
          <div className="mt-0.5 text-[11px] text-[var(--zl-text-muted)]">
            {persistedUnlock ? t.options.persistedUnlockSub : t.options.ramKeySub}
          </div>
        </div>

        <div className="rounded-[12px] border border-[var(--zl-border)] bg-[var(--zl-surface)] p-4">
          <div className="flex items-center justify-between">
            <Network className="h-4 w-4 text-[var(--zl-accent)]" strokeWidth={1.5} />
            <span
              style={{
                backgroundColor: 'var(--zl-success-bg)',
                borderColor: 'var(--zl-success-border)',
                color: 'var(--zl-success)',
              }}
              className="rounded-[6px] border px-2 py-0.5 text-[10px] font-medium"
            >
              {t.options.zeroBackendBadge}
            </span>
          </div>
          <div className="mt-2.5 text-xs font-semibold">{t.options.cspTitle}</div>
          <div className="mt-0.5 text-[11px] text-[var(--zl-text-muted)]">{t.options.cspSub}</div>
        </div>

        <div className="rounded-[12px] border border-[var(--zl-border)] bg-[var(--zl-surface)] p-4">
          <div className="flex items-center justify-between">
            <ShieldCheck className="h-4 w-4 text-[var(--zl-accent)]" strokeWidth={1.5} />
            <span className="text-[11px] font-semibold text-[var(--zl-text)]">
              <span className="zl-tabular">{activeCount}</span> {t.options.keysWord}
            </span>
          </div>
          <div className="mt-2.5 text-xs font-semibold">{t.options.lastSyncTitle}</div>
          <div className="mt-0.5 text-[11px] text-[var(--zl-text-muted)]">
            {snapshot.syncStatus.lastSyncedAt
              ? new Date(snapshot.syncStatus.lastSyncedAt).toLocaleTimeString()
              : t.options.neverSynced}
          </div>
        </div>
      </div>

      {integrityResult && (
        <div
          style={{
            backgroundColor: integrityResult.valid ? 'var(--zl-success-bg)' : 'var(--zl-danger-bg)',
            borderColor: integrityResult.valid
              ? 'var(--zl-success-border)'
              : 'var(--zl-danger-border)',
            color: integrityResult.valid ? 'var(--zl-success)' : 'var(--zl-danger)',
          }}
          className="zl-tabular rounded-[12px] border px-4 py-3 text-xs font-medium"
        >
          {integrityResult.valid
            ? `${t.options.integrityOk} · ${t.options.auditSummaryKeys}: ${integrityResult.entryCount} · ${t.options.auditSummarySlots}: ${integrityResult.slotCount} · ${integrityResult.payloadBytes} B`
            : integrityResult.error || t.common.error}
        </div>
      )}

      <CollapsibleDrawer title={t.options.permsDrawerTitle} subtitle="chrome.permissions.getAll()">
        <div className="zl-tabular space-y-1.5 text-[11px] text-[var(--zl-text-muted)]">
          <div>
            {t.options.permsApiLabel}{' '}
            <span className="break-words text-[var(--zl-text)]">
              {permissions?.permissions?.length ? permissions.permissions.join(', ') : '—'}
            </span>
          </div>
          <div>
            {t.options.permsOriginsLabel}{' '}
            <span className="break-all text-[var(--zl-text)]">
              {permissions?.origins?.length ? permissions.origins.join(', ') : t.options.onlyActiveTab}
            </span>
          </div>
        </div>
      </CollapsibleDrawer>
    </div>
  );
}

import { Plus, Trash2 } from 'lucide-react';
import { useEffect, useState } from 'react';
import { extractOrigin } from '../../../src/core/autofill/domainMatcher';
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

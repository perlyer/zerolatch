import { Link2 } from 'lucide-react';
import { useState } from 'react';
import type { VaultSnapshotResponse } from '../../../src/core/messaging/protocol';
import { getKeepassXcAllowedOriginsSnippet } from '../../../src/core/sync/keepassxcBridge';
import { sendExtensionMessage } from '../../../src/ui/client';
import { CollapsibleDrawer } from '../../../src/ui/components/CollapsibleDrawer';
import { useToast } from '../../../src/ui/components/Toast';
import { useI18n } from '../../../src/ui/useI18n';

export function KeePassXcTab({
  snapshot,
  onRefresh,
}: {
  snapshot: VaultSnapshotResponse;
  onRefresh: () => Promise<void>;
}) {
  const { pushToast } = useToast();
  const { t } = useI18n(snapshot.settings.language);
  const [busy, setBusy] = useState(false);

  const extensionId = typeof chrome !== 'undefined' && chrome.runtime?.id ? chrome.runtime.id : '';
  const snippet = getKeepassXcAllowedOriginsSnippet(extensionId);

  const handleConnect = async () => {
    setBusy(true);
    try {
      const granted = await chrome.permissions.request({ permissions: ['nativeMessaging'] });
      if (!granted) {
        pushToast('warning', 'nativeMessaging permission denied');
        return;
      }
      const res = await sendExtensionMessage<{ databaseHash: string }>({
        type: 'KEEPASSXC_TEST_ASSOCIATE',
      });
      pushToast('success', res.databaseHash.slice(0, 10));
      await onRefresh();
    } catch (err) {
      pushToast('error', err instanceof Error ? err.message : t.common.unknownError);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="text-xs text-[var(--zl-text-muted)]">
          {snapshot.settings.keepassxcDatabaseHash
            ? `${snapshot.settings.keepassxcDatabaseHash.slice(0, 16)}...`
            : t.options.keepassIdle}
        </div>
        <button
          type="button"
          disabled={busy}
          onClick={() => void handleConnect()}
          className="inline-flex items-center gap-1.5 rounded-[8px] bg-[var(--zl-accent)] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[var(--zl-accent-hover)] disabled:opacity-60"
        >
          <Link2 className="h-3.5 w-3.5" strokeWidth={1.5} />
          {busy ? t.options.keepassChecking : t.options.keepassConnect}
        </button>
      </div>

      <CollapsibleDrawer title={t.options.keepassSnippetTitle} subtitle={snippet.hostFilename}>
        <div className="space-y-1 text-[11px] text-[var(--zl-text-muted)]">
          <div>macOS: {snippet.paths.macos}</div>
          <div>Linux: {snippet.paths.linux}</div>
          <div>Windows: {snippet.paths.windows}</div>
        </div>
        <pre className="zl-tabular mt-2.5 overflow-x-auto rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] p-2.5 text-[11px]">
          {snippet.manifestJson}
        </pre>
      </CollapsibleDrawer>
    </div>
  );
}

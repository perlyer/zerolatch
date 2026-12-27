import {
  Check,
  Cloud,
  CloudOff,
  Copy,
  ExternalLink,
  FileUp,
  KeyRound,
  Pencil,
  Plus,
  RefreshCw,
  Trash2,
  X,
} from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { translateError } from '../../../src/core/i18n';
import type { VaultSnapshotResponse } from '../../../src/core/messaging/protocol';
import {
  extractGoogleClientId,
  getGoogleRedirectUri,
  resolveGoogleClientId,
} from '../../../src/core/sync/googleDriveAppData';
import type { AccountSpace } from '../../../src/core/types';
import { sendExtensionMessage } from '../../../src/ui/client';
import { CollapsibleDrawer } from '../../../src/ui/components/CollapsibleDrawer';
import { InfoTooltip } from '../../../src/ui/components/InfoTooltip';
import { useToast } from '../../../src/ui/components/Toast';
import { useI18n } from '../../../src/ui/useI18n';

const COLOR_PRESETS = ['#3B82F6', '#10B981', '#F59E0B', '#EF4444', '#8B5CF6'];
const DRIVE_API_ENABLE_URL = 'https://console.cloud.google.com/apis/library/drive.googleapis.com';
const GOOGLE_CONSENT_URL = 'https://console.cloud.google.com/apis/credentials/consent';
const GOOGLE_CREDENTIALS_URL = 'https://console.cloud.google.com/apis/credentials/oauthclient';
const VALID_CLIENT_ID_RE = /^[0-9]+-[a-z0-9_-]+\.apps\.googleusercontent\.com$/i;

function isRemotePassphraseError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err ?? '');
  return msg.toUpperCase().includes('REMOTE_VAULT_PASSPHRASE_REQUIRED');
}

export function SpacesSyncTab({
  snapshot,
  onRefresh,
}: {
  snapshot: VaultSnapshotResponse;
  onRefresh: () => Promise<void>;
}) {
  const { pushToast } = useToast();
  const { t } = useI18n(snapshot.settings.language);
  const [clientId, setClientId] = useState(snapshot.settings.googleOAuthClientId);
  const [clientIdDirty, setClientIdDirty] = useState(false);
  const [oauthOpen, setOauthOpen] = useState(
    !resolveGoogleClientId(snapshot.settings.googleOAuthClientId),
  );
  const [pendingSpaceId, setPendingSpaceId] = useState<string | null>(null);
  const [copiedRedirect, setCopiedRedirect] = useState(false);
  const [newLabel, setNewLabel] = useState('');
  const [newColor, setNewColor] = useState(COLOR_PRESETS[0]!);
  const [busyId, setBusyId] = useState<string | null>(null);

  // Inline rename & delete confirm state
  const [editingSpaceId, setEditingSpaceId] = useState<string | null>(null);
  const [editingLabel, setEditingLabel] = useState('');
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  // Remote passphrase prompt state (when connecting a 2nd device with different passphrase)
  const [remotePromptMode, setRemotePromptMode] = useState<'connect' | 'sync' | null>(null);
  const [remotePromptSpaceId, setRemotePromptSpaceId] = useState<string | null>(null);
  const [remotePassword, setRemotePassword] = useState('');

  const clientInputRef = useRef<HTMLInputElement>(null);
  const copiedTimerRef = useRef<number | undefined>(undefined);
  const focusTimerRef = useRef<number | undefined>(undefined);

  useEffect(() => {
    if (!clientIdDirty) {
      setClientId(snapshot.settings.googleOAuthClientId);
    }
  }, [snapshot.settings.googleOAuthClientId, clientIdDirty]);

  useEffect(() => {
    return () => {
      if (copiedTimerRef.current !== undefined) window.clearTimeout(copiedTimerRef.current);
      if (focusTimerRef.current !== undefined) window.clearTimeout(focusTimerRef.current);
    };
  }, []);

  const activeSpaces = snapshot.payload.spaces.filter((s) => !s.deletedAt);
  const effectiveClientId = resolveGoogleClientId(clientId || snapshot.settings.googleOAuthClientId);
  const redirectUri = getGoogleRedirectUri();
  const showRemotePassphrasePrompt =
    Boolean(snapshot.syncStatus.needsRemotePassword) || remotePromptMode !== null;

  const saveClientId = async (): Promise<string | null> => {
    const clean = extractGoogleClientId(clientId);
    if (clean && !VALID_CLIENT_ID_RE.test(clean)) {
      pushToast('error', t.options.oauthInvalidClientId);
      clientInputRef.current?.focus();
      return null;
    }
    setBusyId('oauth-save');
    try {
      setClientId(clean);
      setClientIdDirty(false);
      await sendExtensionMessage({
        type: 'UPDATE_SETTINGS',
        patch: { googleOAuthClientId: clean },
      });
      pushToast('success', clean ? t.options.oauthSavedClientId : t.common.save);
      await onRefresh();
      return clean;
    } catch (err) {
      pushToast('error', translateError(t, err));
      return null;
    } finally {
      setBusyId(null);
    }
  };

  const handleSaveAndMaybeConnect = async () => {
    if (busyId !== null) return;
    const saved = await saveClientId();
    if (saved === null) return;
    const effective = resolveGoogleClientId(saved);
    if (!effective) {
      pushToast('warning', t.options.oauthNeedSetup);
      clientInputRef.current?.focus();
      return;
    }
    if (pendingSpaceId) {
      const targetSpaceId = pendingSpaceId;
      setPendingSpaceId(null);
      await handleConnectDrive(targetSpaceId, effective);
    }
  };

  const handleClientInputChange = (value: string) => {
    setClientIdDirty(true);
    setClientId(value.trim().startsWith('{') ? extractGoogleClientId(value) : value);
  };

  const handleOAuthJsonFile = async (file: File | undefined) => {
    if (!file) return;
    try {
      const text = await file.text();
      const extracted = extractGoogleClientId(text);
      if (!extracted || !VALID_CLIENT_ID_RE.test(extracted)) {
        pushToast('error', t.options.oauthInvalidClientId);
        return;
      }
      setClientId(extracted);
      setClientIdDirty(true);
      pushToast('success', 'JSON → Client ID');
    } catch (err) {
      pushToast('error', translateError(t, err));
    }
  };

  const copyRedirectUri = async () => {
    try {
      await navigator.clipboard.writeText(redirectUri);
      setCopiedRedirect(true);
      if (copiedTimerRef.current !== undefined) window.clearTimeout(copiedTimerRef.current);
      copiedTimerRef.current = window.setTimeout(() => {
        copiedTimerRef.current = undefined;
        setCopiedRedirect(false);
      }, 1500);
    } catch (err) {
      pushToast('error', translateError(t, err));
    }
  };

  const handleCreateSpace = async (e: React.FormEvent) => {
    e.preventDefault();
    if (busyId !== null || !newLabel.trim()) return;
    setBusyId('create-space');
    try {
      const space: AccountSpace = {
        id: crypto.randomUUID(),
        label: newLabel.trim(),
        colorTag: newColor,
        updatedAt: Date.now(),
      };
      await sendExtensionMessage({ type: 'UPSERT_SPACE', space });
      setNewLabel('');
      pushToast('success', t.spaces.createdToast.replace('{name}', space.label));
      await onRefresh();
    } catch (err) {
      pushToast('error', translateError(t, err));
    } finally {
      setBusyId(null);
    }
  };

  const handleRenameSpace = async (sp: AccountSpace) => {
    const trimmed = editingLabel.trim();
    if (!trimmed || busyId !== null) return;
    setBusyId(`rename-${sp.id}`);
    try {
      await sendExtensionMessage({
        type: 'UPSERT_SPACE',
        space: {
          ...sp,
          label: trimmed,
          updatedAt: Date.now(),
        },
      });
      setEditingSpaceId(null);
      setEditingLabel('');
      pushToast('success', t.spaces.renamedToast);
      await onRefresh();
    } catch (err) {
      pushToast('error', translateError(t, err));
    } finally {
      setBusyId(null);
    }
  };

  const handleDeleteSpace = async (spaceId: string) => {
    if (busyId !== null) return;
    setBusyId(`delete-${spaceId}`);
    try {
      await sendExtensionMessage({
        type: 'DELETE_SPACE',
        spaceId,
      });
      setConfirmDeleteId(null);
      if (pendingSpaceId === spaceId) setPendingSpaceId(null);
      pushToast('warning', t.spaces.deletedToast);
      await onRefresh();
    } catch (err) {
      pushToast('error', translateError(t, err));
    } finally {
      setBusyId(null);
    }
  };

  const handleConnectDrive = async (
    spaceId: string,
    overrideClientId?: string,
    passphrase?: string,
  ) => {
    const targetClientId = resolveGoogleClientId(overrideClientId ?? clientId);
    if (!targetClientId) {
      setPendingSpaceId(spaceId);
      setOauthOpen(true);
      pushToast('warning', t.options.oauthNeedSetup);
      if (focusTimerRef.current !== undefined) window.clearTimeout(focusTimerRef.current);
      focusTimerRef.current = window.setTimeout(() => {
        focusTimerRef.current = undefined;
        clientInputRef.current?.focus();
      }, 120);
      return;
    }

    setBusyId(spaceId);
    try {
      const granted = await chrome.permissions.request({ permissions: ['identity'] });
      if (!granted) {
        pushToast('warning', t.errors.identityDenied);
        return;
      }
      if (targetClientId !== snapshot.settings.googleOAuthClientId) {
        await sendExtensionMessage({
          type: 'UPDATE_SETTINGS',
          patch: { googleOAuthClientId: targetClientId },
        });
      }
      const res = await sendExtensionMessage<{ email: string }>({
        type: 'CONNECT_GOOGLE_DRIVE_SPACE',
        spaceId,
        ...(passphrase ? { remotePassword: passphrase } : {}),
      });
      setRemotePromptMode(null);
      setRemotePromptSpaceId(null);
      setRemotePassword('');
      pushToast('success', res.email);
      await onRefresh();
    } catch (err) {
      if (isRemotePassphraseError(err)) {
        setRemotePromptMode('connect');
        setRemotePromptSpaceId(spaceId);
        pushToast('warning', t.errors.remotePassphraseRequired);
      } else {
        pushToast('error', translateError(t, err));
      }
    } finally {
      setBusyId(null);
    }
  };

  const handleDisconnectDrive = async (sp: AccountSpace) => {
    if (busyId !== null) return;
    setBusyId(`disconnect-${sp.id}`);
    try {
      await sendExtensionMessage({
        type: 'DISCONNECT_GOOGLE_DRIVE_SPACE',
        spaceId: sp.id,
      });
      pushToast('warning', sp.label);
      await onRefresh();
    } catch (err) {
      pushToast('error', translateError(t, err));
    } finally {
      setBusyId(null);
    }
  };

  const handleSyncAll = async (passphrase?: string) => {
    if (busyId !== null) return;
    setBusyId('all');
    try {
      const res = await sendExtensionMessage<{ synced: number }>({
        type: 'SYNC_NOW',
        ...(passphrase ? { remotePassword: passphrase } : {}),
      });
      setRemotePromptMode(null);
      setRemotePromptSpaceId(null);
      setRemotePassword('');
      pushToast('success', `${t.common.sync}: ${res.synced}`);
      await onRefresh();
    } catch (err) {
      if (isRemotePassphraseError(err)) {
        setRemotePromptMode('sync');
        setRemotePromptSpaceId(null);
        pushToast('warning', t.errors.remotePassphraseRequired);
      } else {
        pushToast('error', translateError(t, err));
      }
    } finally {
      setBusyId(null);
    }
  };

  const handleRemotePasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!remotePassword || busyId !== null) return;
    if (remotePromptMode === 'connect' && remotePromptSpaceId) {
      await handleConnectDrive(remotePromptSpaceId, undefined, remotePassword);
    } else {
      await handleSyncAll(remotePassword);
    }
  };

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-1.5">
            <h2 className="text-base font-semibold">{t.options.spacesTitle}</h2>
            <InfoTooltip text={t.options.spacesTooltip} />
          </div>
          <p className="mt-0.5 text-xs text-[var(--zl-text-muted)]">{t.options.spacesSubtitle}</p>
        </div>

        <button
          type="button"
          onClick={() => void handleSyncAll()}
          disabled={busyId !== null}
          className="inline-flex items-center gap-1.5 rounded-[8px] bg-[var(--zl-accent)] px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-[var(--zl-accent-hover)] active:scale-[0.985] disabled:opacity-60"
        >
          <RefreshCw
            className={`h-3.5 w-3.5 ${busyId === 'all' ? 'animate-spin' : ''}`}
            strokeWidth={1.5}
          />
          {t.options.syncNow}
        </button>
      </div>

      {showRemotePassphrasePrompt && (
        <section
          style={{
            backgroundColor: 'var(--zl-warning-bg)',
            borderColor: 'var(--zl-warning-border)',
          }}
          className="rounded-[12px] border p-4"
        >
          <div className="flex items-start gap-2.5">
            <KeyRound
              className="mt-0.5 h-4 w-4 shrink-0"
              style={{ color: 'var(--zl-warning)' }}
              strokeWidth={1.5}
            />
            <div className="min-w-0 flex-1">
              <h3 className="text-xs font-semibold text-[var(--zl-text)]">
                {t.options.remotePassphraseTitle}
              </h3>
              <p className="mt-0.5 text-[11px] text-[var(--zl-text-muted)]">
                {t.options.remotePassphraseDesc}
              </p>
              <form
                onSubmit={(e) => void handleRemotePasswordSubmit(e)}
                className="mt-2.5 flex flex-wrap items-center gap-2"
              >
                <input
                  type="password"
                  required
                  value={remotePassword}
                  onChange={(e) => setRemotePassword(e.target.value)}
                  placeholder={t.options.remotePassphrasePlaceholder}
                  className="min-w-[200px] flex-1 rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-surface)] px-3 py-1.5 text-xs text-[var(--zl-text)] focus:border-[var(--zl-accent)] focus:outline-none"
                />
                <button
                  type="submit"
                  disabled={busyId !== null}
                  className="rounded-[8px] bg-[var(--zl-accent)] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[var(--zl-accent-hover)] disabled:opacity-60"
                >
                  {t.options.remotePassphraseSubmit}
                </button>
                {remotePromptMode !== null && (
                  <button
                    type="button"
                    disabled={busyId !== null}
                    onClick={() => {
                      setRemotePromptMode(null);
                      setRemotePromptSpaceId(null);
                      setRemotePassword('');
                    }}
                    className="rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-surface)] px-2.5 py-1.5 text-xs font-medium text-[var(--zl-text)] hover:bg-[var(--zl-surface-hover)]"
                  >
                    {t.common.cancel}
                  </button>
                )}
              </form>
            </div>
          </div>
        </section>
      )}

      <section className="rounded-[12px] border border-[var(--zl-border)] bg-[var(--zl-surface)] p-4">
        <div className="flex flex-col gap-2">
          {activeSpaces.map((sp) => {
            const isEditing = editingSpaceId === sp.id;
            const isConfirmingDelete = confirmDeleteId === sp.id;

            return (
              <div
                key={sp.id}
                className="flex flex-col gap-2 rounded-[10px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-3.5 py-2.5"
              >
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex min-w-0 flex-1 items-center gap-3">
                    <span
                      className="h-2.5 w-2.5 shrink-0 rounded-full"
                      style={{ backgroundColor: sp.colorTag }}
                    />
                    {isEditing ? (
                      <form
                        onSubmit={(e) => {
                          e.preventDefault();
                          void handleRenameSpace(sp);
                        }}
                        className="flex min-w-0 flex-1 items-center gap-1.5"
                      >
                        <input
                          type="text"
                          autoFocus
                          required
                          aria-label={t.spaces.renameAction}
                          value={editingLabel}
                          onChange={(e) => setEditingLabel(e.target.value)}
                          onKeyDown={(e) => {
                            if (e.key === 'Escape') {
                              setEditingSpaceId(null);
                              setEditingLabel('');
                            }
                          }}
                          className="min-w-0 flex-1 rounded-[6px] border border-[var(--zl-accent)] bg-[var(--zl-surface)] px-2 py-1 text-xs focus:outline-none"
                        />
                        <button
                          type="submit"
                          disabled={busyId !== null}
                          aria-label={t.common.save}
                          className="rounded-[6px] p-1 text-[var(--zl-success)] hover:bg-[var(--zl-success-bg)] disabled:opacity-50"
                        >
                          <Check className="h-3.5 w-3.5" strokeWidth={1.75} />
                        </button>
                        <button
                          type="button"
                          disabled={busyId !== null}
                          onClick={() => {
                            setEditingSpaceId(null);
                            setEditingLabel('');
                          }}
                          aria-label={t.common.cancel}
                          className="rounded-[6px] p-1 text-[var(--zl-text-muted)] hover:bg-[var(--zl-surface-hover)]"
                        >
                          <X className="h-3.5 w-3.5" strokeWidth={1.5} />
                        </button>
                      </form>
                    ) : (
                      <div className="min-w-0">
                        <p className="truncate text-xs font-semibold">{sp.label}</p>
                        <p className="truncate text-[11px] text-[var(--zl-text-muted)]">
                          {sp.syncProvider ? sp.syncProvider.accountEmailHint : t.options.localOnly}
                        </p>
                      </div>
                    )}
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    {sp.syncProvider ? (
                      <>
                        <span
                          style={{
                            backgroundColor: 'var(--zl-success-bg)',
                            borderColor: 'var(--zl-success-border)',
                            color: 'var(--zl-success)',
                          }}
                          className="rounded-[6px] border px-2 py-0.5 text-[10px] font-medium"
                        >
                          {t.options.connectedBadge}
                        </span>
                        <button
                          type="button"
                          disabled={busyId !== null}
                          onClick={() => void handleDisconnectDrive(sp)}
                          className="inline-flex items-center gap-1 rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-surface)] px-2.5 py-1.5 text-xs font-medium text-[var(--zl-text-muted)] transition hover:bg-[var(--zl-surface-hover)] hover:text-[var(--zl-text)] active:scale-[0.985] disabled:opacity-50"
                        >
                          <CloudOff className="h-3.5 w-3.5" strokeWidth={1.5} />
                          {t.options.disconnectDrive}
                        </button>
                      </>
                    ) : (
                      <button
                        type="button"
                        onClick={() => void handleConnectDrive(sp.id)}
                        disabled={busyId !== null}
                        className="inline-flex items-center gap-1.5 rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-surface)] px-2.5 py-1.5 text-xs font-medium text-[var(--zl-text)] transition hover:bg-[var(--zl-surface-hover)] active:scale-[0.985] disabled:opacity-50"
                      >
                        <Cloud className="h-3.5 w-3.5 text-[var(--zl-accent)]" strokeWidth={1.5} />
                        {busyId === sp.id ? t.options.connecting : t.options.connectDrive}
                      </button>
                    )}

                    {!isEditing && (
                      <button
                        type="button"
                        disabled={busyId !== null}
                        onClick={() => {
                          setConfirmDeleteId(null);
                          setEditingSpaceId(sp.id);
                          setEditingLabel(sp.label);
                        }}
                        className="rounded-[8px] p-1.5 text-[var(--zl-text-muted)] transition hover:bg-[var(--zl-surface-hover)] hover:text-[var(--zl-text)] disabled:opacity-50"
                        title={t.spaces.renameAction}
                        aria-label={t.spaces.renameAction}
                      >
                        <Pencil className="h-3.5 w-3.5" strokeWidth={1.5} />
                      </button>
                    )}

                    {activeSpaces.length > 1 && (
                      <button
                        type="button"
                        disabled={busyId !== null}
                        onClick={() => {
                          setEditingSpaceId(null);
                          setConfirmDeleteId((cur) => (cur === sp.id ? null : sp.id));
                        }}
                        className="rounded-[8px] p-1.5 text-[var(--zl-text-muted)] transition hover:bg-[var(--zl-danger-bg)] hover:text-[var(--zl-danger)] disabled:opacity-50"
                        title={t.common.delete}
                        aria-label={t.common.delete}
                      >
                        <Trash2 className="h-3.5 w-3.5" strokeWidth={1.5} />
                      </button>
                    )}
                  </div>
                </div>

                {isConfirmingDelete && (
                  <div
                    style={{
                      backgroundColor: 'var(--zl-danger-bg)',
                      borderColor: 'var(--zl-danger-border)',
                    }}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-[8px] border px-3 py-2 text-xs"
                  >
                    <span className="text-[var(--zl-text)]">
                      {t.spaces.deleteConfirm.replace('{name}', sp.label)}
                    </span>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        disabled={busyId !== null}
                        onClick={() => setConfirmDeleteId(null)}
                        className="rounded-[6px] border border-[var(--zl-border)] bg-[var(--zl-surface)] px-2.5 py-1 text-[11px] font-medium text-[var(--zl-text)] hover:bg-[var(--zl-surface-hover)]"
                      >
                        {t.common.cancel}
                      </button>
                      <button
                        type="button"
                        disabled={busyId !== null}
                        onClick={() => void handleDeleteSpace(sp.id)}
                        style={{ backgroundColor: 'var(--zl-danger)' }}
                        className="rounded-[6px] px-2.5 py-1 text-[11px] font-semibold text-white hover:opacity-90 disabled:opacity-60"
                      >
                        {t.common.delete}
                      </button>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>

        <form onSubmit={(e) => void handleCreateSpace(e)} className="mt-3 flex flex-wrap gap-2">
          <input
            type="text"
            value={newLabel}
            onChange={(e) => setNewLabel(e.target.value)}
            placeholder={t.options.newSpacePlaceholder}
            className="min-w-[160px] flex-1 rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-3 py-2 text-xs focus:border-[var(--zl-accent)] focus:outline-none"
          />
          <div className="flex items-center gap-1.5 px-1">
            {COLOR_PRESETS.map((c) => (
              <button
                key={c}
                type="button"
                onClick={() => setNewColor(c)}
                className={`h-4 w-4 rounded-full transition ${
                  newColor === c
                    ? 'ring-2 ring-[var(--zl-accent)] ring-offset-2 ring-offset-[var(--zl-surface)]'
                    : ''
                }`}
                style={{ backgroundColor: c }}
                aria-label={c}
                aria-pressed={newColor === c}
              />
            ))}
          </div>
          <button
            type="submit"
            disabled={busyId !== null}
            className="inline-flex items-center gap-1 rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-3 py-2 text-xs font-medium transition hover:bg-[var(--zl-surface-hover)] active:scale-[0.985] disabled:opacity-60"
          >
            <Plus className="h-3.5 w-3.5" strokeWidth={1.5} />
            {t.options.createSpace}
          </button>
        </form>
      </section>

      <CollapsibleDrawer
        open={oauthOpen}
        onOpenChange={setOauthOpen}
        title={t.options.oauthDrawerTitle}
        subtitle={
          effectiveClientId
            ? `Client ID · ${effectiveClientId.slice(0, 18)}…`
            : t.options.oauthDrawerSubtitle
        }
      >
        <div className="flex flex-col gap-3.5">
          {/* Step 1: Google Cloud Links */}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-medium text-[var(--zl-text)]">
              {t.options.oauthStep1}
            </span>
            <div className="flex flex-wrap items-center gap-1.5">
              <a
                href={DRIVE_API_ENABLE_URL}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1 rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-2.5 py-1.5 text-[11px] font-medium text-[var(--zl-text)] transition hover:bg-[var(--zl-surface-hover)]"
              >
                {t.options.oauthEnableDriveApi}
                <ExternalLink className="h-3 w-3 text-[var(--zl-text-muted)]" strokeWidth={1.5} />
              </a>
              <a
                href={GOOGLE_CREDENTIALS_URL}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1 rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-2.5 py-1.5 text-[11px] font-medium text-[var(--zl-text)] transition hover:bg-[var(--zl-surface-hover)]"
              >
                {t.options.oauthOpenConsole}
                <ExternalLink className="h-3 w-3 text-[var(--zl-text-muted)]" strokeWidth={1.5} />
              </a>
            </div>
          </div>

          {/* Step 2: OAuth Consent Screen & Test Users */}
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--zl-border)] pt-3">
            <span className="text-xs font-medium text-[var(--zl-text)]">
              {t.options.oauthStepConsent}
            </span>
            <a
              href={GOOGLE_CONSENT_URL}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-2.5 py-1.5 text-[11px] font-medium text-[var(--zl-text)] transition hover:bg-[var(--zl-surface-hover)]"
            >
              {t.options.oauthOpenConsent}
              <ExternalLink className="h-3 w-3 text-[var(--zl-text-muted)]" strokeWidth={1.5} />
            </a>
          </div>

          {/* Step 3: Copy Redirect URI */}
          <div className="flex flex-col gap-1.5 border-t border-[var(--zl-border)] pt-3">
            <span className="text-xs font-medium text-[var(--zl-text)]">
              {t.options.oauthStep2}
            </span>
            <div className="flex items-center gap-2 rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-3 py-1.5">
              <code className="zl-tabular min-w-0 flex-1 truncate text-[11px] text-[var(--zl-text-muted)]">
                {redirectUri}
              </code>
              <button
                type="button"
                onClick={() => void copyRedirectUri()}
                className="inline-flex shrink-0 items-center gap-1 rounded-[6px] border border-[var(--zl-border)] bg-[var(--zl-surface)] px-2 py-1 text-[11px] font-medium text-[var(--zl-text)] transition hover:bg-[var(--zl-surface-hover)] active:scale-95"
              >
                {copiedRedirect ? (
                  <Check
                    className="zl-pop h-3 w-3"
                    style={{ color: 'var(--zl-success)' }}
                    strokeWidth={2}
                  />
                ) : (
                  <Copy className="h-3 w-3 text-[var(--zl-text-muted)]" strokeWidth={1.5} />
                )}
                {t.common.copy}
              </button>
            </div>
          </div>

          {/* Step 4: Paste ID / JSON or Upload client_secret.json */}
          <div className="flex flex-col gap-1.5 border-t border-[var(--zl-border)] pt-3">
            <span className="text-xs font-medium text-[var(--zl-text)]">
              {t.options.oauthStep3}
            </span>
            <div className="flex flex-wrap items-center gap-2">
              <input
                ref={clientInputRef}
                type="text"
                value={clientId}
                onChange={(e) => handleClientInputChange(e.target.value)}
                placeholder="1234567890-xxxx.apps.googleusercontent.com"
                className="zl-tabular min-w-[200px] flex-1 rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-3 py-2 text-xs focus:border-[var(--zl-accent)] focus:outline-none"
              />
              <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-2.5 py-2 text-xs font-medium text-[var(--zl-text)] transition hover:bg-[var(--zl-surface-hover)] active:scale-[0.985]">
                <FileUp className="h-3.5 w-3.5 text-[var(--zl-text-muted)]" strokeWidth={1.5} />
                {t.options.oauthUploadJson}
                <input
                  type="file"
                  accept=".json,application/json"
                  className="hidden"
                  onChange={(e) => {
                    const file = e.target.files?.[0];
                    e.target.value = '';
                    void handleOAuthJsonFile(file);
                  }}
                />
              </label>
              <button
                type="button"
                disabled={busyId !== null}
                onClick={() => void handleSaveAndMaybeConnect()}
                className="rounded-[8px] bg-[var(--zl-accent)] px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-[var(--zl-accent-hover)] active:scale-[0.985] disabled:opacity-60"
              >
                {pendingSpaceId ? t.options.oauthSaveAndConnect : t.common.save}
              </button>
            </div>
          </div>
        </div>
      </CollapsibleDrawer>
    </div>
  );
}

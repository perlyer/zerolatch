import * as Dialog from '@radix-ui/react-dialog';
import {
  Check,
  Cloud,
  Copy,
  Eye,
  EyeOff,
  Fingerprint,
  Lock,
  Pencil,
  Plus,
  QrCode,
  RefreshCw,
  ScanLine,
  Search,
  Settings,
  Star,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { BRAND } from '../../src/config/brand';
import {
  doesEntryMatchPage,
  extractEtldPlusOne,
  suggestDomainsForIssuer,
} from '../../src/core/autofill/domainMatcher';
import { isValidBase32, normalizeBase32 } from '../../src/core/crypto/base32';
import { calibrateArgon2id } from '../../src/core/crypto/kdf';
import { type TranslationDict, translateError } from '../../src/core/i18n';
import type {
  VaultSnapshotResponse,
  VaultStatusResponse,
} from '../../src/core/messaging/protocol';
import {
  formatOtpCode,
  generateHotp,
  generateTotp,
  getTotpWindowInfo,
} from '../../src/core/otp/totp';
import { parseOtpAuthUri } from '../../src/core/otp/uri';
import type {
  KdfProfileName,
  OtpEntry,
  OtpEntryDraft,
  ZeroLatchSettings,
} from '../../src/core/types';
import { sendExtensionMessage } from '../../src/ui/client';
import { CountdownRing } from '../../src/ui/components/CountdownRing';
import { GitHubPill } from '../../src/ui/components/GitHubPill';
import { IssuerMonogram } from '../../src/ui/components/IssuerMonogram';
import { QrCodeModal } from '../../src/ui/components/QrCodeModal';
import { Select } from '../../src/ui/components/Select';
import { ZeroLatchLogo } from '../../src/ui/components/ZeroLatchLogo';
import { useI18n } from '../../src/ui/useI18n';
import { useTheme } from '../../src/ui/useTheme';

function evaluatePasswordStrength(pw: string): 0 | 1 | 2 | 3 {
  if (!pw) return 0;
  let score = 0;
  if (pw.length >= 8) score++;
  if (pw.length >= 12 && (/[A-Z]/.test(pw) || /[0-9]/.test(pw))) score++;
  if (pw.length >= 14 && /[^A-Za-z0-9]/.test(pw)) score++;
  return Math.max(1, score) as 1 | 2 | 3;
}

function isValidVaultEnvelopeJson(raw: string): boolean {
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    return Boolean(
      parsed &&
        typeof parsed === 'object' &&
        parsed.version === 2 &&
        Array.isArray(parsed.slots) &&
        typeof parsed.payloadNonceHex === 'string' &&
        typeof parsed.ciphertextBase64 === 'string',
    );
  } catch {
    return false;
  }
}

function AddEntryDialog({
  open,
  onOpenChange,
  spaces,
  activeTabDomain,
  t,
  onAdded,
}: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  spaces: Array<{ id: string; label: string; colorTag: string }>;
  activeTabDomain: string | null;
  t: TranslationDict;
  onAdded: () => Promise<void>;
}) {
  const [uriInput, setUriInput] = useState('');
  const [issuer, setIssuer] = useState('');
  const [accountName, setAccountName] = useState('');
  const [secret, setSecret] = useState('');
  const [domains, setDomains] = useState('');
  const [spaceId, setSpaceId] = useState(spaces[0]?.id ?? '');
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const wasOpenRef = useRef(false);

  useEffect(() => {
    if (open && !wasOpenRef.current) {
      setUriInput('');
      setIssuer('');
      setAccountName('');
      setSecret('');
      setDomains('');
      setSpaceId(spaces[0]?.id ?? '');
      setError(null);
    }
    wasOpenRef.current = open;
  }, [open, spaces]);

  useEffect(() => {
    if (open && spaces.length > 0 && !spaces.some((s) => s.id === spaceId)) {
      setSpaceId(spaces[0]!.id);
    }
  }, [open, spaces, spaceId]);

  const handleParseUri = (val: string) => {
    setUriInput(val);
    if (val.trim().toLowerCase().startsWith('otpauth://')) {
      try {
        const parsed = parseOtpAuthUri(val);
        setIssuer(parsed.issuer);
        setAccountName(parsed.accountName);
        setSecret(parsed.secretBase32);
        const suggested = suggestDomainsForIssuer(parsed.issuer);
        if (suggested.length > 0 && !domains) {
          setDomains(suggested.join(', '));
        }
        setError(null);
      } catch (err) {
        setError(translateError(t, err));
      }
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const normSecret = normalizeBase32(secret);
    if (!isValidBase32(normSecret) || normSecret.length < 8) {
      setError(t.popup.invalidSecret);
      return;
    }

    const validSpaceId = spaces.some((s) => s.id === spaceId) ? spaceId : spaces[0]?.id;
    if (!validSpaceId) {
      setError(t.errors.spaceNotFound);
      return;
    }

    setSaving(true);
    try {
      let draft: OtpEntryDraft;
      if (uriInput.trim().toLowerCase().startsWith('otpauth://')) {
        draft = parseOtpAuthUri(uriInput.trim());
        draft.issuer = issuer.trim() || draft.issuer;
        draft.accountName = accountName.trim() || draft.accountName;
        draft.secretBase32 = normSecret;
      } else {
        draft = {
          issuer: issuer.trim() || t.popup.unknownService,
          accountName: accountName.trim() || issuer.trim() || t.popup.defaultAccount,
          secretBase32: normSecret,
          kind: 'totp',
          algorithm: 'SHA1',
          digits: 6,
          period: 30,
        };
      }
      draft.allowedDomains = domains
        .split(/[,\s]+/)
        .map((d) => d.trim().toLowerCase())
        .filter(Boolean);

      await sendExtensionMessage({
        type: 'ADD_ENTRY',
        draft,
        spaceId: validSpaceId,
      });
      await onAdded();
      setUriInput('');
      setIssuer('');
      setAccountName('');
      setSecret('');
      setDomains('');
      onOpenChange(false);
    } catch (err) {
      setError(translateError(t, err));
    } finally {
      setSaving(false);
    }
  };

  const handleScanTab = async () => {
    setError(null);
    setSaving(true);
    try {
      await sendExtensionMessage({ type: 'TRIGGER_ACTIVE_TAB_SCAN' });
      onOpenChange(false);
      window.close();
    } catch (err) {
      const msg = err instanceof Error ? err.message : '';
      if (/cannot access|scripting|restricted|no active/i.test(msg)) {
        setError(t.popup.scanQrNoTab);
      } else {
        setError(translateError(t, err));
      }
    } finally {
      setSaving(false);
    }
  };

  const domainTokens = domains
    .split(/[,\s]+/)
    .map((d) => d.trim().toLowerCase())
    .filter(Boolean);

  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="zl-overlay-in fixed inset-0 z-40 bg-black/60 backdrop-blur-xs" />
        <Dialog.Content
          aria-describedby={undefined}
          className="zl-dialog-in fixed top-1/2 left-1/2 z-50 w-[354px] -translate-x-1/2 -translate-y-1/2 rounded-[12px] border border-[var(--zl-border)] bg-[var(--zl-surface)] p-4 text-[var(--zl-text)] shadow-2xl"
        >
          <div className="flex items-center justify-between">
            <Dialog.Title className="text-sm font-semibold">{t.popup.addDialogTitle}</Dialog.Title>
            <Dialog.Close asChild>
              <button
                type="button"
                className="rounded-[8px] p-1 text-[var(--zl-text-muted)] hover:bg-[var(--zl-surface-hover)] hover:text-[var(--zl-text)]"
                aria-label={t.common.close}
              >
                <X className="h-4 w-4" strokeWidth={1.5} />
              </button>
            </Dialog.Close>
          </div>

          <form onSubmit={(e) => void handleSubmit(e)} className="mt-3 flex flex-col gap-2.5">
            <label className="flex flex-col gap-1">
              <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
                {t.popup.uriLabel}
              </span>
              <input
                type="text"
                value={uriInput}
                onChange={(e) => handleParseUri(e.target.value)}
                placeholder="otpauth://totp/GitHub:user@mail.com?secret=..."
                className="rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-2.5 py-1.5 text-xs text-[var(--zl-text)] focus:border-[var(--zl-accent)] focus:outline-none"
              />
            </label>

            <div className="grid grid-cols-2 gap-2">
              <label className="flex flex-col gap-1">
                <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
                  {t.popup.issuerLabel}
                </span>
                <input
                  type="text"
                  required
                  value={issuer}
                  onChange={(e) => setIssuer(e.target.value)}
                  placeholder="GitHub"
                  className="rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-2.5 py-1.5 text-xs text-[var(--zl-text)] focus:border-[var(--zl-accent)] focus:outline-none"
                />
              </label>
              <label className="flex flex-col gap-1">
                <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
                  {t.popup.accountLabel}
                </span>
                <input
                  type="text"
                  value={accountName}
                  onChange={(e) => setAccountName(e.target.value)}
                  placeholder="alex@company.dev"
                  className="rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-2.5 py-1.5 text-xs text-[var(--zl-text)] focus:border-[var(--zl-accent)] focus:outline-none"
                />
              </label>
            </div>

            <label className="flex flex-col gap-1">
              <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
                {t.popup.secretLabel}
              </span>
              <input
                type="text"
                required
                value={secret}
                onChange={(e) => setSecret(e.target.value)}
                placeholder="JBSWY3DPEHPK3PXP"
                className="zl-tabular rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-2.5 py-1.5 text-xs text-[var(--zl-text)] focus:border-[var(--zl-accent)] focus:outline-none"
              />
            </label>

            <div className="grid grid-cols-2 gap-2">
              <div className="flex min-w-0 flex-col gap-1">
                <label className="flex flex-col gap-1">
                  <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
                    {t.popup.domainLabel}
                  </span>
                  <input
                    type="text"
                    value={domains}
                    onChange={(e) => setDomains(e.target.value)}
                    placeholder="github.com"
                    className="rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-2.5 py-1.5 text-xs text-[var(--zl-text)] focus:border-[var(--zl-accent)] focus:outline-none"
                  />
                </label>
                {activeTabDomain && !domainTokens.includes(activeTabDomain.toLowerCase()) && (
                  <button
                    type="button"
                    onClick={() =>
                      setDomains((prev) =>
                        prev.trim() ? `${prev.trim()}, ${activeTabDomain}` : activeTabDomain,
                      )
                    }
                    title={activeTabDomain}
                    className="max-w-full w-fit truncate rounded-[6px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-2 py-0.5 text-[10px] font-medium text-[var(--zl-accent)] transition hover:bg-[var(--zl-surface-hover)] active:scale-95"
                  >
                    + {activeTabDomain}
                  </button>
                )}
              </div>
              <label className="flex flex-col gap-1">
                <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
                  {t.popup.spaceLabel}
                </span>
                <Select
                  value={spaceId}
                  onChange={(e) => setSpaceId(e.target.value)}
                  className="!py-1.5 !pr-7 !pl-2"
                >
                  {spaces.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.label}
                    </option>
                  ))}
                </Select>
              </label>
            </div>

            {error && (
              <p
                style={{
                  backgroundColor: 'var(--zl-danger-bg)',
                  borderColor: 'var(--zl-danger-border)',
                  color: 'var(--zl-danger)',
                }}
                className="rounded-[8px] border px-2.5 py-1.5 text-[11px]"
              >
                {error}
              </p>
            )}

            <div className="mt-1 flex items-center gap-2">
              <button
                type="submit"
                disabled={saving}
                className="flex-1 rounded-[8px] bg-[var(--zl-accent)] px-3 py-2 text-xs font-semibold text-white transition hover:bg-[var(--zl-accent-hover)] active:scale-[0.985] disabled:opacity-60"
              >
                {saving ? t.common.saving : t.common.save}
              </button>
              <button
                type="button"
                disabled={saving}
                onClick={() => void handleScanTab()}
                className="inline-flex items-center gap-1.5 rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-3 py-2 text-xs font-medium text-[var(--zl-text)] transition hover:bg-[var(--zl-surface-hover)] active:scale-[0.985] disabled:opacity-60"
              >
                <ScanLine className="h-3.5 w-3.5" strokeWidth={1.5} />
                {t.popup.scanQrBtn}
              </button>
            </div>
          </form>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

function EditEntryDialog({
  entry,
  onClose,
  spaces,
  activeTabDomain,
  t,
  onSaved,
}: {
  entry: OtpEntry | null;
  onClose: () => void;
  spaces: Array<{ id: string; label: string; colorTag: string }>;
  activeTabDomain: string | null;
  t: TranslationDict;
  onSaved: () => Promise<void>;
}) {
  const [issuer, setIssuer] = useState('');
  const [accountName, setAccountName] = useState('');
  const [domains, setDomains] = useState('');
  const [spaceId, setSpaceId] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (entry) {
      setIssuer(entry.issuer);
      setAccountName(entry.accountName);
      setDomains(entry.allowedDomains.join(', '));
      setSpaceId(entry.spaceId);
      setError(null);
    }
  }, [entry]);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!entry) return;
    setError(null);
    setSaving(true);
    try {
      const validSpaceId = spaces.some((s) => s.id === spaceId) ? spaceId : entry.spaceId;
      await sendExtensionMessage({
        type: 'UPDATE_ENTRY',
        entry: {
          ...entry,
          issuer: issuer.trim() || entry.issuer,
          accountName: accountName.trim() || entry.accountName,
          allowedDomains: domains
            .split(/[,\s]+/)
            .map((d) => d.trim().toLowerCase())
            .filter(Boolean),
          spaceId: validSpaceId,
        },
      });
      await onSaved();
      onClose();
    } catch (err) {
      setError(translateError(t, err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog.Root open={Boolean(entry)} onOpenChange={(open) => !open && !saving && onClose()}>
      <Dialog.Portal>
        <Dialog.Overlay className="zl-overlay-in fixed inset-0 z-40 bg-black/60 backdrop-blur-xs" />
        <Dialog.Content
          aria-describedby={undefined}
          className="zl-dialog-in fixed top-1/2 left-1/2 z-50 w-[354px] -translate-x-1/2 -translate-y-1/2 rounded-[12px] border border-[var(--zl-border)] bg-[var(--zl-surface)] p-4 text-[var(--zl-text)] shadow-2xl"
        >
          <div className="flex items-center justify-between">
            <Dialog.Title className="text-sm font-semibold">{t.popup.editDialogTitle}</Dialog.Title>
            <Dialog.Close asChild>
              <button
                type="button"
                className="rounded-[8px] p-1 text-[var(--zl-text-muted)] hover:bg-[var(--zl-surface-hover)] hover:text-[var(--zl-text)]"
                aria-label={t.common.close}
              >
                <X className="h-4 w-4" strokeWidth={1.5} />
              </button>
            </Dialog.Close>
          </div>

          <form onSubmit={(e) => void handleSave(e)} className="mt-3 flex flex-col gap-2.5">
            <label className="flex flex-col gap-1">
              <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
                {t.popup.issuerLabel}
              </span>
              <input
                type="text"
                required
                value={issuer}
                onChange={(e) => setIssuer(e.target.value)}
                className="rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-2.5 py-1.5 text-xs focus:border-[var(--zl-accent)] focus:outline-none"
              />
            </label>

            <label className="flex flex-col gap-1">
              <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
                {t.popup.accountLabel}
              </span>
              <input
                type="text"
                value={accountName}
                onChange={(e) => setAccountName(e.target.value)}
                className="rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-2.5 py-1.5 text-xs focus:border-[var(--zl-accent)] focus:outline-none"
              />
            </label>

            <div className="grid grid-cols-2 gap-2">
              <div className="flex min-w-0 flex-col gap-1">
                <label className="flex flex-col gap-1">
                  <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
                    {t.popup.domainLabel}
                  </span>
                  <input
                    type="text"
                    value={domains}
                    onChange={(e) => setDomains(e.target.value)}
                    className="rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-2.5 py-1.5 text-xs focus:border-[var(--zl-accent)] focus:outline-none"
                  />
                </label>
                {activeTabDomain &&
                  !domains
                    .split(/[,\s]+/)
                    .map((d) => d.trim().toLowerCase())
                    .includes(activeTabDomain.toLowerCase()) && (
                    <button
                      type="button"
                      onClick={() =>
                        setDomains((prev) =>
                          prev.trim() ? `${prev.trim()}, ${activeTabDomain}` : activeTabDomain,
                        )
                      }
                      title={activeTabDomain}
                      className="max-w-full w-fit truncate rounded-[6px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-2 py-0.5 text-[10px] font-medium text-[var(--zl-accent)] transition hover:bg-[var(--zl-surface-hover)] active:scale-95"
                    >
                      + {activeTabDomain}
                    </button>
                  )}
              </div>
              <label className="flex flex-col gap-1">
                <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
                  {t.popup.spaceLabel}
                </span>
                <Select
                  value={spaceId}
                  onChange={(e) => setSpaceId(e.target.value)}
                  className="!py-1.5 !pr-7 !pl-2"
                >
                  {spaces.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.label}
                    </option>
                  ))}
                </Select>
              </label>
            </div>

            {error && (
              <p
                style={{
                  backgroundColor: 'var(--zl-danger-bg)',
                  borderColor: 'var(--zl-danger-border)',
                  color: 'var(--zl-danger)',
                }}
                className="rounded-[8px] border px-2.5 py-1.5 text-[11px]"
              >
                {error}
              </p>
            )}

            <button
              type="submit"
              disabled={saving}
              className="mt-1 rounded-[8px] bg-[var(--zl-accent)] px-3 py-2 text-xs font-semibold text-white transition hover:bg-[var(--zl-accent-hover)] active:scale-[0.985] disabled:opacity-60"
            >
              {saving ? t.common.saving : t.common.save}
            </button>
          </form>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

function DeleteConfirmDialog({
  entry,
  onClose,
  t,
  onDeleted,
}: {
  entry: OtpEntry | null;
  onClose: () => void;
  t: TranslationDict;
  onDeleted: () => Promise<void>;
}) {
  const [deleting, setDeleting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (entry) setError(null);
  }, [entry]);

  const handleConfirm = async () => {
    if (!entry) return;
    setError(null);
    setDeleting(true);
    try {
      await sendExtensionMessage({
        type: 'DELETE_ENTRY',
        entryId: entry.id,
      });
      await onDeleted();
      onClose();
    } catch (err) {
      setError(translateError(t, err));
    } finally {
      setDeleting(false);
    }
  };

  const displayName = entry
    ? entry.accountName
      ? `${entry.issuer} · ${entry.accountName}`
      : entry.issuer
    : '';

  return (
    <Dialog.Root open={Boolean(entry)} onOpenChange={(open) => !open && !deleting && onClose()}>
      <Dialog.Portal>
        <Dialog.Overlay className="zl-overlay-in fixed inset-0 z-40 bg-black/60 backdrop-blur-xs" />
        <Dialog.Content
          aria-describedby={undefined}
          className="zl-dialog-in fixed top-1/2 left-1/2 z-50 w-[332px] -translate-x-1/2 -translate-y-1/2 rounded-[12px] border border-[var(--zl-border)] bg-[var(--zl-surface)] p-4 text-[var(--zl-text)] shadow-2xl"
        >
          <div className="flex items-start justify-between gap-2">
            <Dialog.Title className="text-sm font-semibold">
              {t.popup.deleteConfirmTitle}
            </Dialog.Title>
            <Dialog.Close asChild>
              <button
                type="button"
                disabled={deleting}
                className="shrink-0 rounded-[8px] p-1 text-[var(--zl-text-muted)] hover:bg-[var(--zl-surface-hover)] hover:text-[var(--zl-text)]"
                aria-label={t.common.close}
              >
                <X className="h-4 w-4" strokeWidth={1.5} />
              </button>
            </Dialog.Close>
          </div>

          <p className="mt-2 break-words text-xs text-[var(--zl-text-muted)]">
            {t.popup.deleteConfirmDesc.replace('{name}', displayName)}
          </p>

          {error && (
            <p
              style={{
                backgroundColor: 'var(--zl-danger-bg)',
                borderColor: 'var(--zl-danger-border)',
                color: 'var(--zl-danger)',
              }}
              className="mt-2.5 rounded-[8px] border px-2.5 py-1.5 text-[11px]"
            >
              {error}
            </p>
          )}

          <div className="mt-4 flex items-center justify-end gap-2">
            <button
              type="button"
              disabled={deleting}
              onClick={onClose}
              className="rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-3 py-1.5 text-xs font-medium text-[var(--zl-text)] transition hover:bg-[var(--zl-surface-hover)] disabled:opacity-60"
            >
              {t.common.cancel}
            </button>
            <button
              type="button"
              disabled={deleting}
              onClick={() => void handleConfirm()}
              style={{
                backgroundColor: 'var(--zl-danger)',
              }}
              className="rounded-[8px] px-3 py-1.5 text-xs font-semibold text-white transition hover:opacity-90 active:scale-[0.985] disabled:opacity-60"
            >
              {t.common.delete}
            </button>
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

export default function App() {
  const [status, setStatus] = useState<VaultStatusResponse | null>(null);
  const [snapshot, setSnapshot] = useState<VaultSnapshotResponse | null>(null);
  const [settings, setSettings] = useState<ZeroLatchSettings | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [activeTabUrl, setActiveTabUrl] = useState<string>('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [authErrorTick, setAuthErrorTick] = useState(0);
  const [busy, setBusy] = useState(false);

  // Restore .enc.json onboarding state
  const [restoreOpen, setRestoreOpen] = useState(false);
  const [restoreFileName, setRestoreFileName] = useState('');
  const [restoreJson, setRestoreJson] = useState('');
  const [restorePassword, setRestorePassword] = useState('');
  const [showRestorePassword, setShowRestorePassword] = useState(false);

  const [selectedSpaceId, setSelectedSpaceId] = useState<string>('all');
  const [search, setSearch] = useState('');
  const [selectedIndex, setSelectedIndex] = useState(0);
  const [codesById, setCodesById] = useState<Record<string, string>>({});
  const [nextCodesById, setNextCodesById] = useState<Record<string, string>>({});
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [qrEntry, setQrEntry] = useState<OtpEntry | null>(null);
  const [editEntry, setEditEntry] = useState<OtpEntry | null>(null);
  const [deleteEntry, setDeleteEntry] = useState<OtpEntry | null>(null);
  const [addOpen, setAddOpen] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [hotpBusyId, setHotpBusyId] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const searchInputRef = useRef<HTMLInputElement>(null);
  const clipboardTimerRef = useRef<number | undefined>(undefined);
  const autoScannedRef = useRef(false);

  useTheme(settings?.theme ?? 'system');
  const { t } = useI18n(settings?.language ?? 'auto');

  const handleCloseQr = useCallback(() => setQrEntry(null), []);

  const refreshState = useCallback(async () => {
    try {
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
    } catch (err) {
      setLoadError(err instanceof Error ? translateError(t, err) : t.common.connectionFailed);
    }
  }, [t]);

  useEffect(() => {
    void refreshState();
    chrome.tabs.query({ active: true, currentWindow: true }).then(([tab]) => {
      if (tab?.url) setActiveTabUrl(tab.url);
    });
  }, [refreshState]);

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
        void refreshState();
      }
    };
    chrome.storage.onChanged.addListener(onStorageChanged);
    return () => chrome.storage.onChanged.removeListener(onStorageChanged);
  }, [refreshState]);

  useEffect(() => {
    if (!snapshot || autoScannedRef.current) return;
    if (!activeTabUrl.startsWith('https://') && !activeTabUrl.startsWith('http://localhost')) return;
    autoScannedRef.current = true;
    void sendExtensionMessage({ type: 'TRIGGER_ACTIVE_TAB_SCAN' }).catch(() => undefined);
  }, [snapshot, activeTabUrl]);

  useEffect(() => {
    const id = window.setInterval(() => setNowMs(Date.now()), 250);
    return () => window.clearInterval(id);
  }, []);

  const activeEntries = useMemo(() => {
    if (!snapshot) return [];
    const list = snapshot.payload.entries.filter((e) => !e.deletedAt);
    const bySpace =
      selectedSpaceId === 'all' ? list : list.filter((e) => e.spaceId === selectedSpaceId);

    const q = search.trim().toLowerCase();
    const filtered = q
      ? bySpace.filter(
          (e) =>
            e.issuer.toLowerCase().includes(q) ||
            e.accountName.toLowerCase().includes(q) ||
            e.allowedDomains.some((d) => d.includes(q)),
        )
      : bySpace;

    return [...filtered].sort((a, b) => {
      const aMatch = activeTabUrl ? doesEntryMatchPage(activeTabUrl, a) : false;
      const bMatch = activeTabUrl ? doesEntryMatchPage(activeTabUrl, b) : false;
      if (aMatch !== bMatch) return aMatch ? -1 : 1;
      if (a.favorite !== b.favorite) return a.favorite ? -1 : 1;
      return a.issuer.localeCompare(b.issuer);
    });
  }, [snapshot, selectedSpaceId, search, activeTabUrl]);

  useEffect(() => {
    setSelectedIndex((prev) =>
      activeEntries.length === 0 ? 0 : Math.min(prev, activeEntries.length - 1),
    );
  }, [activeEntries.length]);

  const windowKey = Math.floor(nowMs / 1000);
  useEffect(() => {
    if (!snapshot) return;
    let cancelled = false;
    const entries = snapshot.payload.entries.filter((e) => !e.deletedAt);

    Promise.all(
      entries.map(async (entry) => {
        if (entry.kind === 'hotp') {
          const code = await generateHotp(entry.secretBase32, entry.counter ?? 0, {
            algorithm: entry.algorithm,
            digits: entry.digits,
            kind: 'hotp',
          });
          return [entry.id, code, code] as const;
        }
        const opts = {
          algorithm: entry.algorithm,
          digits: entry.digits,
          period: entry.period,
          kind: entry.kind,
        };
        const [code, nextCode] = await Promise.all([
          generateTotp(entry.secretBase32, opts, nowMs),
          generateTotp(entry.secretBase32, opts, nowMs + entry.period * 1000),
        ]);
        return [entry.id, code, nextCode] as const;
      }),
    )
      .then((triples) => {
        if (!cancelled) {
          setCodesById(Object.fromEntries(triples.map(([id, c]) => [id, c])));
          setNextCodesById(Object.fromEntries(triples.map(([id, _c, nc]) => [id, nc])));
        }
      })
      .catch(() => undefined);

    return () => {
      cancelled = true;
    };
  }, [snapshot, windowKey]);

  const copyCodeSafely = useCallback(
    async (entry: OtpEntry) => {
      const win = getTotpWindowInfo(entry.period, nowMs);
      const code =
        entry.kind !== 'hotp' && win.shouldUseNextWindow
          ? (nextCodesById[entry.id] ?? codesById[entry.id])
          : codesById[entry.id];
      if (!code) return;
      await navigator.clipboard.writeText(code);
      setCopiedId(entry.id);
      window.setTimeout(() => setCopiedId((cur) => (cur === entry.id ? null : cur)), 1600);

      if (clipboardTimerRef.current) window.clearTimeout(clipboardTimerRef.current);
      const clearMs = (settings?.clipboardClearSeconds ?? 30) * 1000;
      if (clearMs > 0) {
        clipboardTimerRef.current = window.setTimeout(() => {
          void navigator.clipboard
            .readText()
            .then((currentClip) => {
              if (currentClip === code) {
                return navigator.clipboard.writeText('');
              }
            })
            .catch(() => undefined);
        }, clearMs);
      }
    },
    [codesById, nextCodesById, nowMs, settings?.clipboardClearSeconds],
  );

  useEffect(() => {
    if (!snapshot || addOpen || qrEntry || editEntry || deleteEntry) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (activeEntries.length === 0) return;
      const activeEl = document.activeElement;
      const isNavFocus = activeEl === document.body || activeEl === searchInputRef.current;

      if (e.key === 'ArrowDown' && isNavFocus) {
        e.preventDefault();
        setSelectedIndex((prev) => (prev + 1) % activeEntries.length);
      } else if (e.key === 'ArrowUp' && isNavFocus) {
        e.preventDefault();
        setSelectedIndex((prev) => (prev - 1 + activeEntries.length) % activeEntries.length);
      } else if (e.key === 'Enter' && isNavFocus) {
        const entry = activeEntries[selectedIndex];
        if (entry) {
          e.preventDefault();
          void copyCodeSafely(entry);
        }
      } else if ((e.key === 'q' || e.key === 'Q') && activeEl === document.body) {
        const entry = activeEntries[selectedIndex];
        if (entry) {
          e.preventDefault();
          setQrEntry(entry);
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [
    snapshot,
    addOpen,
    qrEntry,
    editEntry,
    deleteEntry,
    activeEntries,
    selectedIndex,
    copyCodeSafely,
  ]);

  const failAuth = (message: string) => {
    setAuthError(message);
    setAuthErrorTick((n) => n + 1);
  };

  const handleCreateVault = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    if (password.length < 8) {
      failAuth(t.auth.min8Chars);
      return;
    }
    if (password !== confirmPassword) {
      failAuth(t.auth.passwordMismatch);
      return;
    }
    setBusy(true);
    try {
      const calibratedProfile: KdfProfileName = await calibrateArgon2id();
      await sendExtensionMessage({
        type: 'CREATE_VAULT',
        password,
        kdfProfile: calibratedProfile,
      });
      setPassword('');
      setConfirmPassword('');
      await refreshState();
    } catch (err) {
      failAuth(translateError(t, err));
    } finally {
      setBusy(false);
    }
  };

  const handleRestoreFile = async (file: File | undefined) => {
    if (!file) return;
    setAuthError(null);
    try {
      const text = await file.text();
      if (!isValidVaultEnvelopeJson(text)) {
        setRestoreJson('');
        setRestoreFileName('');
        failAuth(t.auth.restoreCorruptFile);
        return;
      }
      setRestoreJson(text);
      setRestoreFileName(file.name);
    } catch {
      setRestoreJson('');
      setRestoreFileName('');
      failAuth(t.auth.restoreCorruptFile);
    }
  };

  const handleRestoreVault = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    if (!restoreJson || !isValidVaultEnvelopeJson(restoreJson)) {
      failAuth(t.auth.restoreCorruptFile);
      return;
    }
    if (!restorePassword) {
      failAuth(t.auth.restoreWrongPassword);
      return;
    }
    setBusy(true);
    try {
      await sendExtensionMessage({
        type: 'RESTORE_VAULT_ENVELOPE',
        envelopeJson: restoreJson,
        password: restorePassword,
      });
      setRestoreJson('');
      setRestoreFileName('');
      setRestorePassword('');
      await refreshState();
    } catch (err) {
      const msg = err instanceof Error ? err.message.toLowerCase() : '';
      if (msg.includes('password') || msg.includes('unlock') || msg.includes('decrypt')) {
        failAuth(t.auth.restoreWrongPassword);
      } else if (
        msg.includes('json') ||
        msg.includes('envelope') ||
        msg.includes('version') ||
        msg.includes('nonce') ||
        msg.includes('corrupt')
      ) {
        failAuth(t.auth.restoreCorruptFile);
      } else {
        failAuth(translateError(t, err));
      }
    } finally {
      setBusy(false);
    }
  };

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    setBusy(true);
    try {
      await sendExtensionMessage({ type: 'UNLOCK_VAULT_PASSWORD', password });
      setPassword('');
      await refreshState();
    } catch {
      failAuth(t.auth.wrongPassword);
    } finally {
      setBusy(false);
    }
  };

  const togglePrivacyBlur = async () => {
    try {
      setActionError(null);
      const next = !(settings?.privacyBlur ?? false);
      const updated = await sendExtensionMessage<ZeroLatchSettings>({
        type: 'UPDATE_SETTINGS',
        patch: { privacyBlur: next },
      });
      setSettings(updated);
    } catch (err) {
      setActionError(translateError(t, err));
    }
  };

  const toggleFavorite = async (entry: OtpEntry) => {
    try {
      setActionError(null);
      await sendExtensionMessage({
        type: 'UPDATE_ENTRY',
        entry: { ...entry, favorite: !entry.favorite },
      });
      await refreshState();
    } catch (err) {
      setActionError(translateError(t, err));
    }
  };

  const handleSyncNow = async () => {
    if (syncing) return;
    setSyncing(true);
    setActionError(null);
    try {
      await sendExtensionMessage({ type: 'SYNC_NOW' });
      await refreshState();
    } catch (err) {
      setActionError(translateError(t, err));
    } finally {
      setSyncing(false);
    }
  };

  const handleNextHotp = async (entryId: string) => {
    if (hotpBusyId) return;
    setHotpBusyId(entryId);
    setActionError(null);
    try {
      await sendExtensionMessage({ type: 'GENERATE_CODE_FOR_ENTRY', entryId });
      await refreshState();
    } catch (err) {
      setActionError(translateError(t, err));
    } finally {
      setHotpBusyId(null);
    }
  };

  const openOptions = () => {
    void chrome.runtime.openOptionsPage();
  };

  const openImportOptions = () => {
    const url = chrome.runtime.getURL('options.html#import');
    void chrome.tabs.create({ url });
  };

  if (loadError) {
    return (
      <div className="flex h-[560px] flex-col items-center justify-center gap-3 bg-[var(--zl-bg)] px-6 text-center text-[var(--zl-text)]">
        <ZeroLatchLogo size={40} />
        <p className="text-xs text-[var(--zl-danger)]">{loadError}</p>
        <button
          type="button"
          onClick={() => void refreshState()}
          className="rounded-[8px] bg-[var(--zl-accent)] px-3 py-1.5 text-xs font-semibold text-white transition active:scale-[0.985]"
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
        className="flex h-[560px] items-center justify-center bg-[var(--zl-bg)]"
      >
        <ZeroLatchLogo size={36} className="animate-pulse" />
      </div>
    );
  }

  // --- Onboarding (Centered Hero Card) ---
  if (!status.initialized) {
    const strength = evaluatePasswordStrength(password);
    const strengthColor =
      strength === 3
        ? 'var(--zl-success)'
        : strength === 2
          ? 'var(--zl-warning)'
          : 'var(--zl-danger)';
    const strengthText =
      strength === 3
        ? t.auth.strengthStrong
        : strength === 2
          ? t.auth.strengthFair
          : t.auth.strengthWeak;

    return (
      <div className="flex h-[560px] flex-col bg-[var(--zl-bg)] text-[var(--zl-text)]">
        <div className="zl-fade-up flex flex-1 flex-col items-center justify-center overflow-y-auto px-5 py-4">
          <ZeroLatchLogo size={48} />
          <h1 className="mt-3 text-base font-semibold tracking-tight">{t.auth.createTitle}</h1>
          <p className="mt-0.5 text-xs text-[var(--zl-text-muted)]">{t.auth.createSubtitle}</p>

          {!restoreOpen ? (
            <form
              onSubmit={(e) => void handleCreateVault(e)}
              className="mt-5 w-full rounded-[12px] border border-[var(--zl-border)] bg-[var(--zl-surface)] p-4 shadow-sm"
            >
              <div className="flex flex-col gap-3">
                <label className="flex flex-col gap-1">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
                      {t.auth.masterPassword}
                    </span>
                    {password.length > 0 && (
                      <span style={{ color: strengthColor }} className="text-[10px] font-medium">
                        {strengthText}
                      </span>
                    )}
                  </div>
                  <div className="relative">
                    <input
                      type={showPassword ? 'text' : 'password'}
                      autoFocus
                      required
                      minLength={8}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder={t.auth.min8Chars}
                      className="w-full rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] py-2 pr-9 pl-3 text-xs focus:border-[var(--zl-accent)] focus:outline-none"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((v) => !v)}
                      className="absolute top-1/2 right-2.5 -translate-y-1/2 text-[var(--zl-text-muted)] hover:text-[var(--zl-text)]"
                      aria-label={showPassword ? t.qrModal.hide : t.qrModal.show}
                    >
                      {showPassword ? (
                        <EyeOff className="h-3.5 w-3.5" strokeWidth={1.5} />
                      ) : (
                        <Eye className="h-3.5 w-3.5" strokeWidth={1.5} />
                      )}
                    </button>
                  </div>
                  <div className="mt-0.5 grid grid-cols-3 gap-1">
                    {[1, 2, 3].map((step) => (
                      <div
                        key={step}
                        className="h-1 rounded-full transition-colors"
                        style={{
                          backgroundColor:
                            strength >= step ? strengthColor : 'var(--zl-border)',
                        }}
                      />
                    ))}
                  </div>
                </label>

                <label className="flex flex-col gap-1">
                  <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
                    {t.auth.confirmPassword}
                  </span>
                  <input
                    type={showPassword ? 'text' : 'password'}
                    required
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    className="rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-3 py-2 text-xs focus:border-[var(--zl-accent)] focus:outline-none"
                  />
                </label>

                {authError && (
                  <p
                    key={authErrorTick}
                    style={{
                      backgroundColor: 'var(--zl-danger-bg)',
                      borderColor: 'var(--zl-danger-border)',
                      color: 'var(--zl-danger)',
                    }}
                    className="zl-shake rounded-[8px] border px-2.5 py-1.5 text-[11px]"
                  >
                    {authError}
                  </p>
                )}

                <button
                  type="submit"
                  disabled={busy}
                  className="mt-1 rounded-[8px] bg-[var(--zl-accent)] px-4 py-2 text-xs font-semibold text-white transition hover:bg-[var(--zl-accent-hover)] active:scale-[0.985] disabled:opacity-60"
                >
                  {busy ? t.auth.creatingCta : t.auth.createCta}
                </button>
              </div>
            </form>
          ) : (
            <form
              onSubmit={(e) => void handleRestoreVault(e)}
              className="mt-5 w-full rounded-[12px] border border-[var(--zl-border)] bg-[var(--zl-surface)] p-4 shadow-sm"
            >
              <div className="flex flex-col gap-3">
                <div className="flex flex-col gap-1">
                  <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
                    {t.auth.restoreFileLabel}
                  </span>
                  <label className="inline-flex cursor-pointer items-center justify-between gap-2 rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-3 py-2 text-xs text-[var(--zl-text)] transition hover:bg-[var(--zl-surface-hover)]">
                    <span className="truncate">
                      {restoreFileName || t.auth.restoreChooseFile}
                    </span>
                    <Upload className="h-3.5 w-3.5 shrink-0 text-[var(--zl-accent)]" strokeWidth={1.5} />
                    <input
                      type="file"
                      accept=".json,.enc.json,application/json"
                      className="hidden"
                      onChange={(e) => {
                        const file = e.target.files?.[0];
                        e.target.value = '';
                        void handleRestoreFile(file);
                      }}
                    />
                  </label>
                </div>

                <label className="flex flex-col gap-1">
                  <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
                    {t.auth.restorePasswordLabel}
                  </span>
                  <div className="relative">
                    <input
                      type={showRestorePassword ? 'text' : 'password'}
                      required
                      value={restorePassword}
                      onChange={(e) => setRestorePassword(e.target.value)}
                      className="w-full rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] py-2 pr-9 pl-3 text-xs focus:border-[var(--zl-accent)] focus:outline-none"
                    />
                    <button
                      type="button"
                      onClick={() => setShowRestorePassword((v) => !v)}
                      className="absolute top-1/2 right-2.5 -translate-y-1/2 text-[var(--zl-text-muted)] hover:text-[var(--zl-text)]"
                      aria-label={showRestorePassword ? t.qrModal.hide : t.qrModal.show}
                    >
                      {showRestorePassword ? (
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
                    className="zl-shake rounded-[8px] border px-2.5 py-1.5 text-[11px]"
                  >
                    {authError}
                  </p>
                )}

                <button
                  type="submit"
                  disabled={busy || !restoreJson}
                  className="mt-1 rounded-[8px] bg-[var(--zl-accent)] px-4 py-2 text-xs font-semibold text-white transition hover:bg-[var(--zl-accent-hover)] active:scale-[0.985] disabled:opacity-60"
                >
                  {busy ? t.auth.restoringCta : t.auth.restoreCta}
                </button>
              </div>
            </form>
          )}

          <button
            type="button"
            onClick={() => {
              setRestoreOpen((v) => !v);
              setAuthError(null);
            }}
            className="mt-3 text-xs font-medium text-[var(--zl-accent)] hover:underline"
          >
            {restoreOpen ? t.common.back : t.auth.restoreToggle}
          </button>
        </div>

        <footer className="flex items-center justify-between border-t border-[var(--zl-border)] bg-[var(--zl-surface)] px-4 py-2.5">
          <span className="zl-tabular text-[11px] text-[var(--zl-text-muted)]">
            v{BRAND.version} · {t.auth.footerKdf}
          </span>
          <GitHubPill />
        </footer>
      </div>
    );
  }

  // --- Locked Screen (Centered Hero Card) ---
  if (status.locked || !snapshot) {
    return (
      <div className="flex h-[560px] flex-col bg-[var(--zl-bg)] text-[var(--zl-text)]">
        <div className="flex items-center justify-end px-3.5 pt-3">
          <button
            type="button"
            onClick={openOptions}
            className="rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-surface)] p-1.5 text-[var(--zl-text-muted)] transition hover:bg-[var(--zl-surface-hover)] hover:text-[var(--zl-text)] active:scale-95"
            title={t.common.settings}
          >
            <Settings className="h-4 w-4" strokeWidth={1.5} />
          </button>
        </div>

        <div className="zl-fade-up flex flex-1 flex-col items-center justify-center px-5 pb-4">
          <ZeroLatchLogo size={48} />
          <h1 className="mt-3 text-base font-semibold tracking-tight">{t.auth.lockedTitle}</h1>
          <p className="mt-0.5 text-xs text-[var(--zl-text-muted)]">{t.auth.lockedSubtitle}</p>

          <form
            onSubmit={(e) => void handleUnlock(e)}
            className="mt-5 w-full rounded-[12px] border border-[var(--zl-border)] bg-[var(--zl-surface)] p-4 shadow-sm"
          >
            <div className="flex flex-col gap-3">
              <label className="flex flex-col gap-1">
                <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
                  {t.auth.masterPassword}
                </span>
                <div className="relative">
                  <input
                    type={showPassword ? 'text' : 'password'}
                    autoFocus
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="w-full rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] py-2 pr-9 pl-3 text-xs focus:border-[var(--zl-accent)] focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    className="absolute top-1/2 right-2.5 -translate-y-1/2 text-[var(--zl-text-muted)] hover:text-[var(--zl-text)]"
                    aria-label={showPassword ? t.qrModal.hide : t.qrModal.show}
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
                  className="zl-shake rounded-[8px] border px-2.5 py-1.5 text-[11px]"
                >
                  {authError}
                </p>
              )}

              <button
                type="submit"
                disabled={busy}
                className="rounded-[8px] bg-[var(--zl-accent)] px-4 py-2 text-xs font-semibold text-white transition hover:bg-[var(--zl-accent-hover)] active:scale-[0.985] disabled:opacity-60"
              >
                {busy ? t.common.unlocking : t.common.unlock}
              </button>

              {status.hasPrfSlot && (
                <>
                  <div className="border-t border-[var(--zl-border)]" />
                  <button
                    type="button"
                    onClick={openOptions}
                    className="flex w-full items-center justify-center gap-2 rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-3 py-2 text-xs font-medium text-[var(--zl-text)] transition hover:bg-[var(--zl-surface-hover)] active:scale-[0.985]"
                  >
                    <Fingerprint className="h-4 w-4 text-[var(--zl-accent)]" strokeWidth={1.5} />
                    {t.auth.passkeyTab}
                  </button>
                </>
              )}
            </div>
          </form>
        </div>

        <footer className="flex items-center justify-between border-t border-[var(--zl-border)] bg-[var(--zl-surface)] px-4 py-2.5">
          <span className="zl-tabular text-[11px] text-[var(--zl-text-muted)]">
            v{BRAND.version} · {t.auth.footerRam}
          </span>
          <GitHubPill />
        </footer>
      </div>
    );
  }

  const activeSpaces = snapshot.payload.spaces.filter((s) => !s.deletedAt);
  const spacesById = new Map(activeSpaces.map((s) => [s.id, s]));
  const activeTabDomain = activeTabUrl ? extractEtldPlusOne(activeTabUrl) : null;
  const privacyBlur = settings?.privacyBlur ?? false;

  return (
    <div className="flex h-[560px] flex-col bg-[var(--zl-bg)] text-[var(--zl-text)]">
      {/* Header */}
      <header className="flex items-center justify-between gap-2 border-b border-[var(--zl-border)] bg-[var(--zl-surface)] px-3.5 py-2.5">
        <div className="flex min-w-0 flex-1 items-center gap-2.5">
          <div className="shrink-0">
            <ZeroLatchLogo size={28} />
          </div>
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-1.5">
              <span className="text-sm font-semibold tracking-tight">{BRAND.name}</span>
              {snapshot.syncStatus.connectedAccounts.length > 0 && (
                <button
                  type="button"
                  disabled={syncing || snapshot.syncStatus.status === 'syncing'}
                  onClick={() => void handleSyncNow()}
                  style={{
                    backgroundColor: 'var(--zl-success-bg)',
                    borderColor: 'var(--zl-success-border)',
                    color: 'var(--zl-success)',
                  }}
                  className="inline-flex shrink-0 items-center gap-1 rounded-[6px] border px-1.5 py-0.5 text-[10px] font-medium transition hover:opacity-85 disabled:opacity-60"
                >
                  {syncing || snapshot.syncStatus.status === 'syncing' ? (
                    <RefreshCw className="h-2.5 w-2.5 animate-spin" strokeWidth={1.5} />
                  ) : (
                    <Cloud className="h-2.5 w-2.5" strokeWidth={1.5} />
                  )}
                  {t.common.sync}
                </button>
              )}
            </div>
            {activeTabDomain && (
              <p
                className="truncate text-[10px] text-[var(--zl-text-muted)]"
                title={activeTabDomain}
              >
                {activeTabDomain}
              </p>
            )}
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-1">
          <button
            type="button"
            onClick={() => void togglePrivacyBlur()}
            className={`rounded-[8px] p-1.5 transition hover:bg-[var(--zl-surface-hover)] active:scale-95 ${
              privacyBlur
                ? 'text-[var(--zl-accent)]'
                : 'text-[var(--zl-text-muted)] hover:text-[var(--zl-text)]'
            }`}
            title={privacyBlur ? t.popup.privacyBlurOff : t.popup.privacyBlurOn}
          >
            {privacyBlur ? (
              <EyeOff className="h-4 w-4" strokeWidth={1.5} />
            ) : (
              <Eye className="h-4 w-4" strokeWidth={1.5} />
            )}
          </button>
          <button
            type="button"
            onClick={() => setAddOpen(true)}
            className="rounded-[8px] p-1.5 text-[var(--zl-text-muted)] transition hover:bg-[var(--zl-surface-hover)] hover:text-[var(--zl-text)] active:scale-95"
            title={t.common.add}
          >
            <Plus className="h-4 w-4" strokeWidth={1.5} />
          </button>
          <button
            type="button"
            onClick={() => void sendExtensionMessage({ type: 'LOCK_VAULT' }).then(refreshState)}
            className="rounded-[8px] p-1.5 text-[var(--zl-text-muted)] transition hover:bg-[var(--zl-surface-hover)] hover:text-[var(--zl-warning)] active:scale-95"
            title={t.common.lock}
          >
            <Lock className="h-4 w-4" strokeWidth={1.5} />
          </button>
          <button
            type="button"
            onClick={openOptions}
            className="rounded-[8px] p-1.5 text-[var(--zl-text-muted)] transition hover:bg-[var(--zl-surface-hover)] hover:text-[var(--zl-text)] active:scale-95"
            title={t.common.settings}
          >
            <Settings className="h-4 w-4" strokeWidth={1.5} />
          </button>
        </div>
      </header>

      {actionError && (
        <div
          style={{
            backgroundColor: 'var(--zl-danger-bg)',
            borderColor: 'var(--zl-danger-border)',
            color: 'var(--zl-danger)',
          }}
          className="mx-3.5 mt-2 flex items-center justify-between gap-2 rounded-[8px] border px-2.5 py-1.5 text-[11px]"
        >
          <span className="truncate">{actionError}</span>
          <button
            type="button"
            onClick={() => setActionError(null)}
            aria-label={t.common.close}
            className="shrink-0 rounded-[4px] p-0.5 hover:bg-black/10"
          >
            <X className="h-3 w-3" strokeWidth={1.5} />
          </button>
        </div>
      )}

      {/* Space pills & Search */}
      <div className="flex flex-col gap-2 border-b border-[var(--zl-border)] px-3.5 py-2.5">
        <div className="flex items-center gap-1.5 overflow-x-auto pb-0.5">
          <button
            type="button"
            onClick={() => {
              setSelectedSpaceId('all');
              setSelectedIndex(0);
            }}
            className={`shrink-0 rounded-[8px] border px-2.5 py-1 text-[11px] font-medium transition active:scale-95 ${
              selectedSpaceId === 'all'
                ? 'border-[var(--zl-accent)] bg-[var(--zl-accent)] text-white'
                : 'border-[var(--zl-border)] bg-[var(--zl-surface)] text-[var(--zl-text-muted)] hover:bg-[var(--zl-surface-hover)] hover:text-[var(--zl-text)]'
            }`}
          >
            {t.common.all}
          </button>
          {activeSpaces.map((sp) => (
            <button
              key={sp.id}
              type="button"
              onClick={() => {
                setSelectedSpaceId(sp.id);
                setSelectedIndex(0);
              }}
              className={`inline-flex shrink-0 items-center gap-1.5 rounded-[8px] border px-2.5 py-1 text-[11px] font-medium transition active:scale-95 ${
                selectedSpaceId === sp.id
                  ? 'border-[var(--zl-accent)] bg-[var(--zl-accent)] text-white'
                  : 'border-[var(--zl-border)] bg-[var(--zl-surface)] text-[var(--zl-text-muted)] hover:bg-[var(--zl-surface-hover)] hover:text-[var(--zl-text)]'
              }`}
            >
              <span
                className="h-1.5 w-1.5 rounded-full"
                style={{
                  backgroundColor: selectedSpaceId === sp.id ? '#ffffff' : sp.colorTag,
                }}
              />
              {sp.label}
            </button>
          ))}
        </div>

        <div className="relative">
          <Search
            className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[var(--zl-text-muted)]"
            strokeWidth={1.5}
          />
          <input
            ref={searchInputRef}
            type="text"
            autoFocus
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setSelectedIndex(0);
            }}
            placeholder={t.popup.searchPlaceholder}
            className={`w-full rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-surface)] py-1.5 pl-8 text-xs text-[var(--zl-text)] placeholder:text-[var(--zl-text-muted)] transition-[border-color,box-shadow] duration-150 focus:border-[var(--zl-accent)] focus:shadow-[0_0_0_3px_var(--zl-accent-glow)] focus:outline-none ${
              search ? 'pr-7' : 'pr-3'
            }`}
          />
          {search && (
            <button
              type="button"
              onClick={() => {
                setSearch('');
                setSelectedIndex(0);
                searchInputRef.current?.focus();
              }}
              aria-label={t.common.close}
              className="zl-pop absolute top-1/2 right-2 -translate-y-1/2 rounded-[4px] p-0.5 text-[var(--zl-text-muted)] transition hover:bg-[var(--zl-surface-hover)] hover:text-[var(--zl-text)] active:scale-90"
            >
              <X className="h-3 w-3" strokeWidth={1.75} />
            </button>
          )}
        </div>
      </div>

      {/* Entry List */}
      <main className="flex-1 overflow-y-auto p-2.5">
        {activeEntries.length === 0 ? (
          <div className="flex h-full flex-col items-center justify-center px-6 text-center">
            <p className="text-xs font-medium text-[var(--zl-text-muted)]">
              {search ? t.popup.emptySearch : t.popup.emptyVault}
            </p>
            <div className="mt-3 flex gap-2">
              <button
                type="button"
                onClick={() => setAddOpen(true)}
                className="rounded-[8px] bg-[var(--zl-accent)] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[var(--zl-accent-hover)]"
              >
                {t.popup.addKey}
              </button>
              <button
                type="button"
                onClick={openImportOptions}
                className="rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-surface)] px-3 py-1.5 text-xs font-medium text-[var(--zl-text)] hover:bg-[var(--zl-surface-hover)]"
              >
                {t.popup.importBtn}
              </button>
            </div>
          </div>
        ) : (
          <div className="flex flex-col gap-1.5">
            {activeEntries.map((entry, idx) => {
              const code = codesById[entry.id] ?? '------';
              const nextCode = nextCodesById[entry.id];
              const win = getTotpWindowInfo(entry.period, nowMs);
              const isSiteMatch = activeTabUrl ? doesEntryMatchPage(activeTabUrl, entry) : false;
              const space = spacesById.get(entry.spaceId);
              const isSelected = idx === selectedIndex;

              return (
                <div
                  key={entry.id}
                  onMouseEnter={() => setSelectedIndex(idx)}
                  onClick={() => void copyCodeSafely(entry)}
                  style={{
                    animationDelay: `${Math.min(idx, 8) * 20}ms`,
                    ...(isSelected
                      ? {
                          borderColor: 'var(--zl-accent)',
                          boxShadow: '0 0 0 1px var(--zl-accent-glow)',
                        }
                      : undefined),
                  }}
                  className="zl-fade-up group flex cursor-pointer items-center justify-between rounded-[12px] border border-[var(--zl-border)] bg-[var(--zl-surface)] px-3 py-2.5 transition duration-150 hover:bg-[var(--zl-surface-hover)] active:scale-[0.99]"
                >
                  <div className="flex min-w-0 flex-1 items-center gap-2.5 pr-2">
                    <IssuerMonogram issuer={entry.issuer} size={34} />
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5">
                        <span className="truncate text-xs font-semibold text-[var(--zl-text)]">
                          {entry.issuer}
                        </span>
                        {isSiteMatch && (
                          <span
                            style={{
                              backgroundColor: 'var(--zl-success-bg)',
                              borderColor: 'var(--zl-success-border)',
                              color: 'var(--zl-success)',
                            }}
                            className="shrink-0 whitespace-nowrap rounded-[6px] border px-1.5 py-0.5 text-[9px] font-semibold"
                          >
                            {t.popup.siteBadge}
                          </span>
                        )}
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            void toggleFavorite(entry);
                          }}
                          className={`shrink-0 transition ${
                            entry.favorite
                              ? 'opacity-100'
                              : 'opacity-0 group-hover:opacity-60 group-focus-within:opacity-60 focus:opacity-100 hover:!opacity-100'
                          }`}
                          title={t.popup.favoriteToggle}
                        >
                          <Star
                            className={`h-3 w-3 transition-transform ${
                              entry.favorite
                                ? 'zl-pop fill-amber-400 text-amber-400'
                                : 'text-[var(--zl-text-muted)]'
                            }`}
                            strokeWidth={1.5}
                          />
                        </button>
                      </div>
                      <div className="mt-0.5 flex items-center gap-1.5 text-[11px] text-[var(--zl-text-muted)]">
                        {space && (
                          <span
                            className="h-1.5 w-1.5 shrink-0 rounded-full"
                            style={{ backgroundColor: space.colorTag }}
                          />
                        )}
                        <span className="truncate">{entry.accountName}</span>
                      </div>
                    </div>
                  </div>

                  <div className="flex shrink-0 items-center gap-1.5">
                    <div className="flex flex-col items-end">
                      <span
                        key={code}
                        className={`zl-tabular zl-code-flip whitespace-nowrap text-sm font-bold tracking-wider text-[var(--zl-text)] transition ${
                          privacyBlur ? 'blur-[5px] group-hover:blur-none' : ''
                        }`}
                      >
                        {formatOtpCode(code)}
                      </span>
                      {entry.kind !== 'hotp' && win.remainingSeconds <= 5 && nextCode && (
                        <span
                          className={`zl-tabular text-[10px] text-[var(--zl-warning)] transition ${
                            privacyBlur ? 'blur-[3px] group-hover:blur-none' : ''
                          }`}
                        >
                          → {formatOtpCode(nextCode)}
                        </span>
                      )}
                    </div>

                    {entry.kind !== 'hotp' ? (
                      <CountdownRing
                        remainingSeconds={win.remainingSeconds}
                        period={entry.period}
                        progress={win.progress}
                        size={28}
                        title={t.common.refreshIn
                          .replace('{seconds}', String(win.remainingSeconds))
                          .replace('{period}', String(entry.period))}
                      />
                    ) : (
                      <button
                        type="button"
                        disabled={hotpBusyId === entry.id}
                        onClick={(e) => {
                          e.stopPropagation();
                          void handleNextHotp(entry.id);
                        }}
                        className="rounded-[6px] p-1 text-[var(--zl-text-muted)] transition hover:bg-[var(--zl-bg)] hover:text-[var(--zl-accent)] disabled:opacity-50"
                        title={t.popup.hotpNextCode}
                        aria-label={t.popup.hotpNextCode}
                      >
                        <RefreshCw
                          className={`h-3.5 w-3.5 ${hotpBusyId === entry.id ? 'animate-spin' : ''}`}
                          strokeWidth={1.5}
                        />
                      </button>
                    )}

                    <div
                      className="flex items-center gap-0.5"
                      onClick={(e) => e.stopPropagation()}
                    >
                      <button
                        type="button"
                        onClick={() => setEditEntry(entry)}
                        className="inline-flex rounded-[6px] p-1 text-[var(--zl-text-muted)] opacity-0 transition-opacity group-hover:opacity-100 group-focus-within:opacity-100 focus:opacity-100 hover:bg-[var(--zl-bg)] hover:text-[var(--zl-text)]"
                        title={t.common.edit}
                        aria-label={t.common.edit}
                      >
                        <Pencil className="h-3.5 w-3.5" strokeWidth={1.5} />
                      </button>
                      <button
                        type="button"
                        onClick={() => setDeleteEntry(entry)}
                        className="inline-flex rounded-[6px] p-1 text-[var(--zl-text-muted)] opacity-0 transition-opacity group-hover:opacity-100 group-focus-within:opacity-100 focus:opacity-100 hover:bg-[var(--zl-danger-bg)] hover:text-[var(--zl-danger)]"
                        title={t.common.delete}
                        aria-label={t.common.delete}
                      >
                        <Trash2 className="h-3.5 w-3.5" strokeWidth={1.5} />
                      </button>
                      <button
                        type="button"
                        onClick={() => void copyCodeSafely(entry)}
                        className="rounded-[6px] p-1 text-[var(--zl-text-muted)] hover:bg-[var(--zl-bg)] hover:text-[var(--zl-text)]"
                        title={t.popup.copyCode}
                        aria-label={t.popup.copyCode}
                      >
                        {copiedId === entry.id ? (
                          <Check
                            className="zl-pop h-3.5 w-3.5"
                            style={{ color: 'var(--zl-success)' }}
                            strokeWidth={1.75}
                          />
                        ) : (
                          <Copy className="h-3.5 w-3.5" strokeWidth={1.5} />
                        )}
                      </button>
                      <button
                        type="button"
                        onClick={() => setQrEntry(entry)}
                        className="rounded-[6px] p-1 text-[var(--zl-text-muted)] hover:bg-[var(--zl-bg)] hover:text-[var(--zl-accent)]"
                        title={t.popup.showQr}
                        aria-label={t.popup.showQr}
                      >
                        <QrCode className="h-3.5 w-3.5" strokeWidth={1.5} />
                      </button>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </main>

      <AddEntryDialog
        open={addOpen}
        onOpenChange={setAddOpen}
        spaces={activeSpaces}
        activeTabDomain={activeTabDomain}
        t={t}
        onAdded={refreshState}
      />

      <EditEntryDialog
        entry={editEntry}
        onClose={() => setEditEntry(null)}
        spaces={activeSpaces}
        activeTabDomain={activeTabDomain}
        t={t}
        onSaved={refreshState}
      />

      <DeleteConfirmDialog
        entry={deleteEntry}
        onClose={() => setDeleteEntry(null)}
        t={t}
        onDeleted={refreshState}
      />

      <QrCodeModal entry={qrEntry} onClose={handleCloseQr} t={t} />
    </div>
  );
}
